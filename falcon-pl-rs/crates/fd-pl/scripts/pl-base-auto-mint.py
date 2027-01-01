#!/usr/bin/env python3
# Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
"""Base Sepolia (chain 84532) FalconBaseVault Deposit watcher -> Falcon BaseDeposit.

Scans FalconBaseVault Deposit(bytes32,address,bytes20,address,uint256,uint64)
logs on Base Sepolia (never touches Ethereum Sepolia v3 settlement) and submits
TxBody::BaseDeposit via `falcon-pl-ctl submit-base-deposit`.

- Resolves dest20 -> Falcon account from:
    1. genesis accounts
    2. run/name-reservations.json (list of {"name": ...} objects, list of strings, or dict)
    3. run/eth-mint-jobs.json (accounts / prior wallet jobs, if present)
    4. local Falcon node read-only HTTP GET /resolve-dest20/<hex> (any active on-chain account)
- Known dest20 inside the 3-day expiry window -> submitted with `--credit-to`.
- Unresolved dest20 inside the 3-day window -> persisted in state["pending"] and retried
  on every poll loop (never dropped when last_block advances).
- Deposit older than 3 days (259,200s) -> submitted with empty `--credit-to`
  so Falcon commits a `base-wd-v1|` refund leaf for `sha256("refund|" || depositId)`.
- PoolFunded events are ignored (never minted).
- Resolved deposit IDs are persisted locally and skipped on restart.

Usage:
  pl-base-auto-mint.py --daemon --vault 0x... --usdc 0x... --rpc https://sepolia.base.org
  pl-base-auto-mint.py --once --txid 0x... --vault 0x... --usdc 0x...
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pl_watcher_submit as pws  # noqa: E402

BASE_SEPOLIA_CHAIN_ID = int(os.environ.get("FPL_BASE_CHAIN_ID", "84532"))
# keccak256("Deposit(bytes32,address,bytes20,address,uint256,uint64)")
DEPOSIT_TOPIC0 = "0xe7783c72791736d4d8af95660d4367bed2f98d8331a095422373e557a4318728"
DEPOSIT_EXPIRY_SECS = 3 * 86_400

ROOT = Path(os.environ.get("PL_ROOT", str(Path.home() / "falcon-pl-public-testnet-2300")))
CTL = Path(os.environ.get("FPL_CTL", str(ROOT / "bin/falcon-pl-ctl")))
RPC = os.environ.get("FPL_RPC", "127.0.0.1:19301")
CHECKPOINT_HTTP = os.environ.get("FPL_CHECKPOINT_HTTP", "http://127.0.0.1:19490")
KEYS = os.environ.get("FPL_KEYS", str(ROOT / "keys"))
WATCHER = os.environ.get("FPL_BASE_WATCHER_ACCOUNT", "watcher-eth").strip() or "watcher-eth"
SCHEME = os.environ.get("FPL_SCHEME", "falcon-512")
NETWORK_ID = os.environ.get("FPL_NETWORK_ID", "2300")
NAME_STORE = Path(os.environ.get("FALCON_PL_NAME_STORE", str(ROOT / "run/name-reservations.json")))
ETH_MINT_JOBS = Path(os.environ.get("MINT_JOBS", str(ROOT / "run/eth-mint-jobs.json")))
STATE_FILE = Path(os.environ.get("BASE_MINT_STATE", str(ROOT / "run/base-mint-state.json")))
POLL_SEC = int(os.environ.get("BASE_POLL_SEC", "8"))
LOG_CHUNK = int(os.environ.get("BASE_LOG_CHUNK", "2000"))
MIN_CONFS = int(os.environ.get("BASE_MIN_CONFS", "2"))
# Accepted-but-never-applied submits are retried with backoff, then parked in
# state["stuck"] for an operator instead of being marked done.
MAX_UNCONFIRMED = int(os.environ.get("BASE_MAX_UNCONFIRMED", "12"))
RETRY_MAX_SECS = int(os.environ.get("BASE_RETRY_MAX_SECS", "600"))

GENESIS_ACCOUNTS = (
    "alice", "bob", "carol", "dave", "sally", "faucet", "treasury", "watcher-browser", "watcher-eth"
)
ACCT_RE = re.compile(r"^[A-Za-z0-9._-]{2,64}$")


def dest20_hex(account: str) -> str:
    return hashlib.sha256(account.strip().lower().encode("utf-8")).hexdigest()[:40]


def rpc_call(url: str, method: str, params: list) -> object:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if "error" in data:
        raise RuntimeError(f"RPC {method} error: {data['error']}")
    return data["result"]


def _add_name(mapping: dict[str, str], raw_name: object) -> None:
    if not isinstance(raw_name, str):
        return
    name = raw_name.strip().lower()
    if ACCT_RE.match(name):
        mapping[dest20_hex(name)] = name


def load_name_map(
    extra_accounts: list[str] | None = None,
    name_store: Path | None = None,
    eth_jobs_path: Path | None = None,
) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for acct in GENESIS_ACCOUNTS:
        _add_name(mapping, acct)
    if extra_accounts:
        for acct in extra_accounts:
            _add_name(mapping, acct)

    ns = name_store if name_store is not None else NAME_STORE
    if ns.exists():
        try:
            raw = json.loads(ns.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for k in raw.keys():
                    _add_name(mapping, k)
            elif isinstance(raw, list):
                for entry in raw:
                    if isinstance(entry, str):
                        _add_name(mapping, entry)
                    elif isinstance(entry, dict):
                        _add_name(mapping, entry.get("name"))
        except Exception:
            pass

    ej = eth_jobs_path if eth_jobs_path is not None else ETH_MINT_JOBS
    if ej.exists():
        try:
            raw = json.loads(ej.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for acct in (raw.get("accounts") or {}).values():
                    _add_name(mapping, acct)
                for job in (raw.get("jobs") or {}).values():
                    if isinstance(job, dict):
                        _add_name(mapping, job.get("account"))
        except Exception:
            pass

    return mapping


def resolve_dest20_via_node(dest20_raw: str, checkpoint_http: str) -> str:
    if not checkpoint_http:
        return ""
    url = checkpoint_http.rstrip("/") + f"/resolve-dest20/{dest20_raw.lower().removeprefix('0x')}"
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        if isinstance(data, dict) and data.get("found"):
            acct = str(data.get("account") or "").strip().lower()
            if ACCT_RE.match(acct) and dest20_hex(acct) == dest20_raw.lower().removeprefix("0x"):
                return acct
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return ""
    return ""


def resolve_credit_to(dest20_raw: str, names: dict[str, str], checkpoint_http: str) -> str:
    key = dest20_raw.lower().removeprefix("0x")
    hit = names.get(key, "")
    if hit:
        return hit
    node_hit = resolve_dest20_via_node(key, checkpoint_http)
    if node_hit:
        names[key] = node_hit
    return node_hit


def parse_deposit_log(lg: dict, usdc_addr: str) -> dict | None:
    topics = lg.get("topics") or []
    if len(topics) < 3 or topics[0].lower() != DEPOSIT_TOPIC0:
        return None
    deposit_id = topics[1].lower().removeprefix("0x").zfill(64)
    sender = topics[2].lower().removeprefix("0x")[-40:]
    data = (lg.get("data") or "").lower().removeprefix("0x")
    if len(data) < 256:
        return None
    # ABI encoding: bytes20 dest20 (left-aligned in 32 bytes), address token (right-aligned),
    # uint256 amount, uint64 timestamp
    dest20 = data[0:40]
    token = data[64 + 24 : 128]
    amount = int(data[128:192], 16)
    ts = int(data[192:256], 16)
    zero_token = "0" * 40
    usdc_norm = usdc_addr.lower().removeprefix("0x")
    if token == zero_token:
        asset = "ETH"
    elif usdc_norm and token == usdc_norm:
        asset = "USDC"
    else:
        return None
    block_num = int(lg["blockNumber"], 16) if isinstance(lg.get("blockNumber"), str) else int(lg.get("blockNumber", 0))
    tx_hash = (lg.get("transactionHash") or "").lower()
    return {
        "deposit_id": deposit_id,
        "sender": "0x" + sender,
        "dest20": "0x" + dest20,
        "dest20_raw": dest20,
        "asset": asset,
        "amount": amount,
        "timestamp": ts,
        "block": block_num,
        "tx_hash": tx_hash,
    }


def base_mint_asset(asset: str, checkpoint_http: str) -> str:
    if asset not in ("ETH", "USDC"):
        return asset
    url = checkpoint_http.rstrip("/") + "/separate-evm-bridges"
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        if isinstance(data, dict) and data.get("active") is True:
            return "BASE_" + asset
    except urllib.error.HTTPError as e:
        if e.code != 404:  # older nodes do not have this endpoint
            raise
    return asset


def submit_base_deposit(
    dep: dict, credit_to: str, dry_run: bool = False, checkpoint_http: str = CHECKPOINT_HTTP
) -> tuple[str, str]:
    """Submit one BaseDeposit and confirm it landed. Returns (pws status, output)."""
    try:
        asset = base_mint_asset(dep["asset"], checkpoint_http or CHECKPOINT_HTTP)
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as e:
        return pws.REJECTED, f"could not read bridge activation status: {e}"
    cmd = [
        str(CTL),
        "--addr", RPC,
        "submit-base-deposit",
        "--account", WATCHER,
        "--asset", asset,
        "--deposit-id", dep["deposit_id"],
        "--sender", dep["sender"],
        "--dest20", dep["dest20"],
        "--credit-to", credit_to,
        "--amount", str(dep["amount"]),
        "--deposit-timestamp", str(dep["timestamp"]),
        "--base-block", str(dep["block"]),
        "--tx-hash", dep["tx_hash"],
        "--scheme", SCHEME,
        "--keys-dir", KEYS,
        "--network-id", NETWORK_ID,
    ]
    if dry_run:
        return "dry-run", "DRY_RUN: " + " ".join(cmd)
    # The mempool answer alone is not enough: another watcher-eth daemon can
    # replace this tx at the same sequence before it seals (31 Dec 2026: three
    # Base deposits marked done but never minted). Serialize and confirm.
    return pws.submit_confirmed(cmd, ctl=CTL, rpc=RPC, account=WATCHER, root=ROOT)


def load_state() -> dict:
    if STATE_FILE.exists():
        try:
            st = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            if isinstance(st, dict):
                st.setdefault("last_block", 0)
                st.setdefault("done", {})
                st.setdefault("pending", {})
                st.setdefault("stuck", {})
                return st
        except Exception:
            pass
    return {"last_block": 0, "done": {}, "pending": {}}


def save_state(st: dict) -> None:
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(st, indent=2) + "\n", encoding="utf-8")
    tmp.replace(STATE_FILE)


def verify_chain_id(rpc_url: str) -> None:
    cid = int(str(rpc_call(rpc_url, "eth_chainId", [])), 16)
    if cid != BASE_SEPOLIA_CHAIN_ID:
        raise RuntimeError(f"Refusing chain_id={cid}: expected Base Sepolia ({BASE_SEPOLIA_CHAIN_ID})")


def process_deposit(
    dep: dict,
    st: dict,
    names: dict[str, str],
    now: int,
    checkpoint_http: str,
    dry_run: bool = False,
) -> bool:
    """Attempt to resolve and submit one deposit. Returns True if state changed."""
    dep_id = dep["deposit_id"]
    if dep_id in st["done"]:
        st["pending"].pop(dep_id, None)
        return False

    credit_to = resolve_credit_to(dep["dest20_raw"], names, checkpoint_http)
    if not credit_to and now <= dep["timestamp"] + DEPOSIT_EXPIRY_SECS:
        if dep_id not in st["pending"]:
            print(
                f"[base-mint] id={dep_id[:12]} asset={dep['asset']} amt={dep['amount']} "
                f"dest20={dep['dest20']} queued pending (unknown account; retries until resolved or 3d refund)",
                flush=True,
            )
            st["pending"][dep_id] = dep
            return True
        return False

    if int(dep.get("next_try", 0)) > now:
        return False
    status, msg = submit_base_deposit(dep, credit_to, dry_run=dry_run, checkpoint_http=checkpoint_http)
    ok = status in (pws.APPLIED, pws.RESOLVED)
    print(
        f"[base-mint] {time.strftime('%Y-%m-%d %H:%M:%S')} id={dep_id[:12]} asset={dep['asset']} "
        f"amt={dep['amount']} to={credit_to or 'REFUND'} status={status} {msg}",
        flush=True,
    )
    if dry_run:
        return False
    if ok:
        st["done"][dep_id] = {
            "asset": dep["asset"], "amount": dep["amount"], "credit_to": credit_to, "status": status,
        }
        st["pending"].pop(dep_id, None)
        return True
    tries = int(dep.get("tries", 0)) + 1
    dep = dict(dep, tries=tries, next_try=now + min(RETRY_MAX_SECS, 15 * (2 ** min(tries, 10))))
    if status == pws.UNCONFIRMED and tries >= MAX_UNCONFIRMED:
        st.setdefault("stuck", {})[dep_id] = dict(dep, last_output=msg[-400:])
        st["pending"].pop(dep_id, None)
        print(f"[base-mint] id={dep_id[:12]} NEEDS OPERATOR: accepted {tries}x but never applied", flush=True)
        return True
    st["pending"][dep_id] = dep
    return True


def main() -> int:
    ap = argparse.ArgumentParser(description="Base Sepolia FalconBaseVault deposit watcher")
    ap.add_argument("--rpc", default=os.environ.get("BASE_SEPOLIA_RPC", "https://sepolia.base.org"))
    ap.add_argument("--vault", default=os.environ.get("BASE_VAULT_ADDR", ""))
    ap.add_argument("--usdc", default=os.environ.get("BASE_USDC_ADDR", ""))
    ap.add_argument("--checkpoint-http", default=CHECKPOINT_HTTP, help="Local Falcon node HTTP base for /resolve-dest20")
    ap.add_argument("--daemon", action="store_true")
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--txid", default="")
    ap.add_argument("--account", default="")
    ap.add_argument("--from-block", type=int, default=0)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    vault = args.vault.strip().lower()
    if not re.fullmatch(r"0x[0-9a-f]{40}", vault):
        print("Error: --vault (or BASE_VAULT_ADDR) must be a 0x 20-byte address", file=sys.stderr)
        return 2

    verify_chain_id(args.rpc)
    extra = [args.account] if args.account else []

    if args.once and args.txid:
        rc = rpc_call(args.rpc, "eth_getTransactionReceipt", [args.txid])
        if not isinstance(rc, dict):
            print(f"Receipt not found for {args.txid}", file=sys.stderr)
            return 1
        names = load_name_map(extra)
        now = int(time.time())
        matched = 0
        failed = 0
        for lg in rc.get("logs") or []:
            if (lg.get("address") or "").lower() != vault:
                continue
            dep = parse_deposit_log(lg, args.usdc)
            if not dep:
                continue
            matched += 1
            credit_to = resolve_credit_to(dep["dest20_raw"], names, args.checkpoint_http)
            if not credit_to and now <= dep["timestamp"] + DEPOSIT_EXPIRY_SECS:
                print(f"Deposit {dep['deposit_id']}: dest20 {dep['dest20']} unknown and not expired", file=sys.stderr)
                continue
            status, msg = submit_base_deposit(dep, credit_to, dry_run=args.dry_run)
            print(f"deposit={dep['deposit_id']} status={status} {msg}")
            if status not in (pws.APPLIED, pws.RESOLVED, "dry-run"):
                failed += 1
        if matched == 0:
            print("No FalconBaseVault Deposit logs found in receipt", file=sys.stderr)
            return 1
        return 1 if failed else 0

    st = load_state()
    if args.from_block > 0 and st.get("last_block", 0) < args.from_block:
        st["last_block"] = args.from_block - 1

    while True:
        latest = int(str(rpc_call(args.rpc, "eth_blockNumber", [])), 16)
        safe = max(0, latest - MIN_CONFS)
        start = st.get("last_block", 0) + 1
        if start <= 1:
            start = max(1, safe - LOG_CHUNK)
        names = load_name_map(extra)
        now = int(time.time())

        # Retry any previously unresolved or failed deposits first
        dirty = False
        for dep in list((st.get("pending") or {}).values()):
            if process_deposit(dep, st, names, now, args.checkpoint_http, dry_run=args.dry_run):
                dirty = True
        if dirty and not args.dry_run:
            save_state(st)

        while start <= safe:
            end = min(safe, start + LOG_CHUNK - 1)
            logs = rpc_call(
                args.rpc,
                "eth_getLogs",
                [{"address": vault, "topics": [DEPOSIT_TOPIC0], "fromBlock": hex(start), "toBlock": hex(end)}],
            )
            for lg in (logs or []):
                dep = parse_deposit_log(lg, args.usdc)
                if not dep:
                    continue
                process_deposit(dep, st, names, now, args.checkpoint_http, dry_run=args.dry_run)
            st["last_block"] = end
            if not args.dry_run:
                save_state(st)
            start = end + 1
        if not args.daemon:
            break
        time.sleep(POLL_SEC)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
