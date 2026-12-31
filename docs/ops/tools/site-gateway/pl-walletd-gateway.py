#!/usr/bin/env python3
"""Authenticated allowlist proxy in front of falcon-pl walletd and the v1 wire port.

Listens on loopback only. Tailscale Funnel terminates public HTTPS and
forwards here. Every route except /health needs the shared key.

  GET  /health                 -> liveness (no auth)
  POST /                       -> walletd action (allowlisted actions only)
  GET  /btc-deposit            -> walletd read-only BitVM2 deposit info
  POST /wire                   -> one newline-JSON wire message to a seat,
                                  filtered like docs/ops/tools/pl-wire-filter-proxy.py
                                  (status_req, account_query, submit_tx; no legacy bond
                                  for a new validator id). Returns the first non-gossip
                                  reply line. Hello / votes / proposals never pass.
"""
from __future__ import annotations

import gzip
import json
import os
import secrets
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LISTEN_HOST = os.environ.get("FPL_GATEWAY_LISTEN_HOST", "127.0.0.1")
LISTEN_PORT = int(os.environ.get("FPL_GATEWAY_LISTEN_PORT", "8790"))
UPSTREAM = os.environ.get("FPL_GATEWAY_UPSTREAM", "http://127.0.0.1:8788").rstrip("/")
KEY_FILE = os.environ.get(
    "FPL_GATEWAY_KEY_FILE",
    "/home/falcon/.config/falcon-pl-gateway/shared.key",
)
# Optional key the gateway sends to walletd (audit M-1: walletd WALLETD_KEY_FILE). Unset/missing
# file = no Authorization header (walletd then must be loopback-only).
UPSTREAM_KEY_FILE = os.environ.get(
    "FPL_GATEWAY_UPSTREAM_KEY_FILE",
    "/home/falcon/.config/falcon-pl-walletd/shared.key",
)


def _upstream_auth() -> dict:
    try:
        if UPSTREAM_KEY_FILE and os.path.isfile(UPSTREAM_KEY_FILE):
            with open(UPSTREAM_KEY_FILE, "r", encoding="utf-8") as f:
                k = f.read().strip()
            if k:
                return {"Authorization": "Bearer " + k}
    except OSError:
        pass
    return {}


# walletd actions the Falcon Ledger site sends. pay / vault-activate are NOT here:
# walletd refuses them anyway (#55/#60 env allowlists empty), so the gateway drops them too.
DEFAULT_ACTIONS = [
    "faucet",
    "claim-proof",
    "eth-open-claim",
    "eth-kickoff",
    "mint-eth-deposit",
    "mint-status",
    "btc-kickoff",
    "btc-take",
    "name-status",
    "name-reserve",
    "name-activate",
    "name-set-addrs",
    "header-proof",
]
ALLOWED_ACTIONS = frozenset(
    a.strip()
    for a in os.environ.get("FPL_GATEWAY_ALLOWED_ACTIONS", ",".join(DEFAULT_ACTIONS)).split(",")
    if a.strip()
)
ALLOWED_GET_PATHS = frozenset({"/btc-deposit", "/btc-bridge"})
import re
TN4_INTAKE_UPSTREAM = os.environ.get("FPL_GATEWAY_TN4_INTAKE_UPSTREAM", "http://127.0.0.1:8790").rstrip("/")
TN4_INTAKE_RE = re.compile(r"^/tn4-intake/(v1/(?:info|faucet|vault-deposits|deposits|deposits/[0-9a-f]{16}|deposits/[0-9a-f]{16}/signatures))$")
# Read-only checkpoint / Base bridge proof routes (FM-38). Forwarded with GET only to the
# node's --checkpoint-http listener. Same shared-key auth as the other allowlisted GETs.
CHECKPOINT_HTTP_UPSTREAM = os.environ.get(
    "FPL_GATEWAY_CHECKPOINT_HTTP_UPSTREAM", "http://127.0.0.1:19490"
).rstrip("/")
CHECKPOINT_GET_RE = re.compile(
    r"^/(?:checkpoints/latest|checkpoint/(?:latest|[0-9]{1,12})|base-claims|eth-claims"
    r"|base-withdrawal-proof(?:/(?:0x)?[0-9a-fA-F]{64})?"
    r"|eth-withdrawal-proof(?:/(?:0x)?[0-9a-fA-F]{64})?|withdrawal-proof)$"
)
CHECKPOINT_QUERY_KEYS = frozenset({"note_id", "epoch", "cp_index", "account", "height"})
MAX_BODY = int(os.environ.get("FPL_GATEWAY_MAX_BODY", str(256 * 1024)))
UPSTREAM_TIMEOUT = float(os.environ.get("FPL_GATEWAY_UPSTREAM_TIMEOUT", "120"))

# ---- wire route --------------------------------------------------------------
WIRE_UPSTREAMS = [
    a.strip()
    for a in os.environ.get("FPL_GATEWAY_WIRE_UPSTREAMS", "127.0.0.1:19301").split(",")
    if a.strip()
]
WIRE_SUBMIT_FANOUT = [
    a.strip()
    for a in os.environ.get(
        "FPL_GATEWAY_WIRE_SUBMIT_FANOUT",
        "127.0.0.1:19301,100.125.97.40:19306,100.108.46.34:19307,100.108.39.55:19312,100.106.108.37:19313,100.115.112.95:19303",
    ).split(",")
    if a.strip()
]


def _fanout_submit_tx(line: bytes, skip_addr: str) -> None:
    def _send_one(addr: str) -> None:
        try:
            wire_once(addr, line, 4.0)
        except Exception:
            pass

    for addr in WIRE_SUBMIT_FANOUT:
        if addr == skip_addr:
            continue
        threading.Thread(target=_send_one, args=(addr,), daemon=True).start()
WIRE_ALLOW = frozenset(
    a.strip()
    for a in os.environ.get("FPL_GATEWAY_WIRE_ALLOW", "status_req,account_query,submit_tx").split(",")
    if a.strip()
)
WIRE_SEATS = frozenset(
    a.strip()
    for a in os.environ.get("FPL_GATEWAY_SEATS", "v1,v3,v6,v10,v11,v12,v13").split(",")
    if a.strip()
)
WIRE_MAX_BODY = int(os.environ.get("FPL_GATEWAY_WIRE_MAX_BODY", str(1 << 20)))
WIRE_MAX_REPLY = int(os.environ.get("FPL_GATEWAY_WIRE_MAX_REPLY", str(64 << 20)))
WIRE_TIMEOUT_DEFAULT = float(os.environ.get("FPL_GATEWAY_WIRE_TIMEOUT", "20"))
WIRE_TIMEOUT_MAX = 30.0
WIRE_SLOTS = threading.BoundedSemaphore(int(os.environ.get("FPL_GATEWAY_WIRE_CONCURRENCY", "32")))
# Same skip-set as the site's pl-rpc.ts: gossip lines are not replies.
GOSSIP = frozenset({
    "hello", "propose_ledger", "propose_header", "need_ledger_body", "ledger_body", "pong",
    "ledger_ok", "skip_packer", "view_change", "online_set_vote", "need_ledgers", "need_txs",
    "txs_batch", "ledgers_batch", "submit_tx",
})


def wire_verdict(raw: bytes):
    """pl-wire-filter-proxy.py verdict(): (ok, reason)."""
    try:
        m = json.loads(raw)
    except Exception:
        return False, "bad json"
    t = m.get("type") if isinstance(m, dict) else None
    if t not in WIRE_ALLOW:
        return False, f"type {t!r} not allowed"
    if t == "submit_tx":
        tx = m.get("tx") if isinstance(m.get("tx"), dict) else {}
        body = tx.get("body") or {}
        kind = body.get("kind") if isinstance(body, dict) else None
        if kind == "bond" and body.get("validator") not in WIRE_SEATS:
            return False, "legacy bond for a new validator id is disabled on the public proxy"
    return True, ""


class WireError(Exception):
    def __init__(self, msg: str, connected: bool):
        super().__init__(msg)
        self.connected = connected


def wire_once(addr: str, line: bytes, timeout: float) -> bytes:
    host, port = addr.rsplit(":", 1)
    deadline = time.monotonic() + timeout
    try:
        s = socket.create_connection((host, int(port)), timeout=min(5.0, timeout))
    except OSError as e:
        raise WireError(f"connect {addr}: {e}", False)
    try:
        s.sendall(line + b"\n")
        buf = b""
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise WireError("timeout", True)
            s.settimeout(left)
            try:
                chunk = s.recv(1 << 16)
            except socket.timeout:
                raise WireError("timeout", True)
            if not chunk:
                raise WireError("upstream closed", True)
            buf += chunk
            if len(buf) > WIRE_MAX_REPLY:
                raise WireError("reply too large", True)
            while b"\n" in buf:
                ln, buf = buf.split(b"\n", 1)
                ln = ln.strip()
                if not ln:
                    continue
                try:
                    t = str((json.loads(ln) or {}).get("type", ""))
                except Exception:
                    continue
                if t in GOSSIP:
                    continue
                return ln
    finally:
        try:
            s.close()
        except OSError:
            pass


def load_key() -> str:
    try:
        with open(KEY_FILE, "r", encoding="utf-8") as f:
            key = f.read().strip()
    except OSError as e:
        print(f"gateway: cannot read key file {KEY_FILE}: {e}", file=sys.stderr)
        sys.exit(1)
    if len(key) < 16:
        print("gateway: shared key too short", file=sys.stderr)
        sys.exit(1)
    return key


SHARED_KEY = load_key()


def extract_key(handler: BaseHTTPRequestHandler) -> str:
    auth = handler.headers.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return (handler.headers.get("X-Fpl-Gateway-Key") or "").strip()


class Handler(BaseHTTPRequestHandler):
    server_version = "falcon-pl-walletd-gateway/1.1"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def _send(self, code: int, body, content_type: str = "application/json", close: bool = False) -> None:
        raw = json.dumps(body, separators=(",", ":")).encode("utf-8") if isinstance(body, dict) else body
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        if close:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        self.wfile.write(raw)

    def _send_maybe_gzip(self, code: int, raw: bytes) -> None:
        # Full status is ~2 MB of JSON; Funnel bandwidth is limited, so compress large replies.
        if len(raw) >= 8192 and "gzip" in (self.headers.get("Accept-Encoding") or "").lower():
            z = gzip.compress(raw, compresslevel=5)
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
            self.send_header("Content-Length", str(len(z)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(z)
            return
        self._send(code, raw)

    def _authed(self) -> bool:
        provided = extract_key(self)
        if not provided or not secrets.compare_digest(provided.encode(), SHARED_KEY.encode()):
            self._send(401, {"ok": False, "error": "unauthorized"})
            return False
        return True

    def _path(self) -> str:
        return self.path.split("?", 1)[0].rstrip("/") or "/"

    def _relay(self, req: urllib.request.Request) -> None:
        try:
            with urllib.request.urlopen(req, timeout=UPSTREAM_TIMEOUT) as resp:
                self._send(resp.status, resp.read(), resp.headers.get("Content-Type", "application/json"))
        except urllib.error.HTTPError as e:
            self._send(e.code, e.read(), e.headers.get("Content-Type", "application/json"))
        except Exception as e:
            self._send(502, {"ok": False, "error": f"upstream error: {type(e).__name__}"})

    def _read_body(self, limit: int):
        # Always consume the body before answering: Funnel keeps upstream connections
        # alive, so an unread body would be parsed as the next request. Anything we
        # cannot consume safely (chunked, bad/oversize length) closes the connection.
        if self.headers.get("Transfer-Encoding"):
            self._send(411, {"ok": False, "error": "Content-Length required"}, close=True)
            return None
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self._send(400, {"ok": False, "error": "bad Content-Length"}, close=True)
            return None
        if length < 0 or length > limit:
            self._send(413, {"ok": False, "error": "body too large"}, close=True)
            return None
        return self.rfile.read(length) if length else b""

    def do_GET(self) -> None:
        path = self._path()
        m_tn4 = TN4_INTAKE_RE.match(path)
        if m_tn4:
            qs = ("?" + self.path.split("?", 1)[1]) if "?" in self.path else ""
            self._relay(urllib.request.Request(
                f"{TN4_INTAKE_UPSTREAM}/{m_tn4.group(1)}{qs}", method="GET",
                headers={"Accept": "application/json", "User-Agent": "falcon-pl-walletd-gateway/1.1"},
            ))
            return
        if path in ("/health", "/healthz"):
            self._send(200, {"ok": True, "service": "falcon-pl-walletd-gateway"})
            return
        if CHECKPOINT_GET_RE.match(path):
            if not self._authed():
                return
            qs = self.path.split("?", 1)[1] if "?" in self.path else ""
            kept = []
            for pair in qs.split("&"):
                if not pair:
                    continue
                k, _, v = pair.partition("=")
                if k not in CHECKPOINT_QUERY_KEYS or not re.fullmatch(r"[A-Za-z0-9._-]{0,80}", v):
                    self._send(400, {"ok": False, "error": "unsupported query parameter"})
                    return
                kept.append(pair)
            target = CHECKPOINT_HTTP_UPSTREAM + path + ("?" + "&".join(kept) if kept else "")
            self._relay(urllib.request.Request(
                target, method="GET",
                headers={"Accept": "application/json", "User-Agent": "falcon-pl-walletd-gateway/1.1"},
            ))
            return
        if path in ALLOWED_GET_PATHS:
            if not self._authed():
                return
            self._relay(urllib.request.Request(
                UPSTREAM + path, method="GET",
                headers={"Accept": "application/json", "User-Agent": "falcon-pl-walletd-gateway/1.1", **_upstream_auth()},
            ))
            return
        self._send(404, {"ok": False, "error": "not found"}, close=True)

    def do_POST(self) -> None:
        path = self._path()
        m_tn4 = TN4_INTAKE_RE.match(path)
        if m_tn4:
            raw = self._read_body(MAX_BODY)
            if raw is None:
                return
            self._relay(urllib.request.Request(
                f"{TN4_INTAKE_UPSTREAM}/{m_tn4.group(1)}", data=raw if raw else b"{}", method="POST",
                headers={"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "falcon-pl-walletd-gateway/1.1"},
            ))
            return
        if path == "/wire":
            self._wire()
            return
        if path != "/":
            self._send(404, {"ok": False, "error": "not found"}, close=True)
            return
        raw = self._read_body(MAX_BODY)
        if raw is None:
            return
        if not self._authed():
            return
        try:
            body = json.loads(raw.decode("utf-8") if raw else "{}")
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send(400, {"ok": False, "error": "invalid JSON"})
            return
        if not isinstance(body, dict):
            self._send(400, {"ok": False, "error": "JSON object required"})
            return
        action = body.get("action", "pay")
        if not isinstance(action, str) or not action.strip():
            self._send(400, {"ok": False, "error": "action must be a string"})
            return
        action = action.strip()
        if action not in ALLOWED_ACTIONS:
            self._send(403, {"ok": False, "error": f"action not allowed: {action[:64]}"})
            return
        self._relay(urllib.request.Request(
            UPSTREAM + "/", data=raw if raw else b"{}", method="POST",
            headers={"Content-Type": "application/json", "Accept": "application/json",
                     "User-Agent": "falcon-pl-walletd-gateway/1.1", **_upstream_auth()},
        ))

    def _wire(self) -> None:
        raw = self._read_body(WIRE_MAX_BODY)
        if raw is None:
            return
        if not self._authed():
            return
        line = raw.strip()
        if not line or b"\n" in line:
            self._send(400, {"type": "err", "msg": "exactly one JSON wire message required"})
            return
        ok, why = wire_verdict(line)
        if not ok:
            sys.stderr.write(f"wire drop: {why}\n")
            self._send(403, {"type": "err", "msg": f"blocked by public proxy: {why}"})
            return
        try:
            timeout = float(self.headers.get("X-Wire-Timeout-Ms") or 0) / 1000.0
        except ValueError:
            timeout = 0
        timeout = min(WIRE_TIMEOUT_MAX, timeout if timeout > 0 else WIRE_TIMEOUT_DEFAULT)
        if not WIRE_SLOTS.acquire(timeout=2):
            self._send(503, {"type": "err", "msg": "gateway busy"})
            return
        try:
            last = "no upstream"
            is_submit = b"\"submit_tx\"" in line
            for addr in WIRE_UPSTREAMS:
                try:
                    reply = wire_once(addr, line, timeout)
                    if is_submit:
                        _fanout_submit_tx(line, addr)
                    self._send_maybe_gzip(200, reply)
                    return
                except WireError as e:
                    last = str(e)
                    if e.connected:  # sent already: don't replay (e.g. submit_tx) elsewhere
                        break
            self._send(502, {"type": "err", "msg": f"wire upstream error: {last}"})
        finally:
            WIRE_SLOTS.release()


def _reject(self) -> None:
    self._send(405, {"ok": False, "error": "method not allowed"}, close=True)


for _m in ("PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"):
    setattr(Handler, "do_" + _m, _reject)


def main() -> None:
    httpd = ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), Handler)
    httpd.daemon_threads = True
    print(
        f"gateway listen {LISTEN_HOST}:{LISTEN_PORT} -> {UPSTREAM} actions={sorted(ALLOWED_ACTIONS)} "
        f"wire={WIRE_UPSTREAMS} wire_allow={sorted(WIRE_ALLOW)}",
        flush=True,
    )
    httpd.serve_forever()


if __name__ == "__main__":
    main()
