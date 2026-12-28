#!/usr/bin/env python3
"""Base Sepolia (chain 84532) FalconBaseVault Deposit watcher -> Falcon BaseDeposit.

Scans FalconBaseVault Deposit(bytes32,address,bytes20,address,uint256,uint64)
logs on Base Sepolia (never touches Ethereum Sepolia v3 settlement) and submits
TxBody::BaseDeposit via `falcon-pl-ctl submit-base-deposit`.

- Known dest20 inside the 3-day expiry window -> submitted with `--credit-to`.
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
import urllib.request
from pathlib import Path

BASE_SEPOLIA_CHAIN_ID = int(os.environ.get("FPL_BASE_CHAIN_ID", "84532"))
# keccak256("Deposit(bytes32,address,bytes20,address,uint256,uint64)")
DEPOSIT_TOPIC0 = "0xe7783c72791736d4d8af95660d4367bed2f98d8331a095422373e557a4318728"
DEPOSIT_EXPIRY_SECS = 3 * 86_400

ROOT = Path(os.environ.get("PL_ROOT", str(Path.home() / "falcon-pl-public-testnet-2300")))
CTL = Path(os.environ.get("FPL_CTL", str(ROOT / "bin/falcon-pl-ctl")))
RPC = os.environ.get("FPL_RPC", "127.0.0.1:19301")
KEYS = os.environ.get("FPL_KEYS", str(ROOT / "keys"))
WATCHER = os.environ.get("FPL_BASE_WATCHER_ACCOUNT", "watcher-eth").strip() or "watcher-eth"
SCHEME = os.environ.get("FPL_SCHEME", "falcon-512")
NETWORK_ID = os.environ.get("FPL_NETWORK_ID", "2300")
NAME_STORE = Path(os.environ.get("FALCON_PL_NAME_STORE", str(ROOT / "run/name-reservations.json")))
STATE_FILE = Path(os.environ.get("BASE_MINT_STATE", str(ROOT / "run/base-mint-state.json")))
POLL_SEC = int(os.environ.get("BASE_POLL_SEC", "8"))
LOG_CHUNK = int(os.environ.get("BASE_LOG_CHUNK", "2000"))
MIN_CONFS = int(os.environ.get("BASE_MIN_CONFS", "2"))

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


def load_name_map(extra_accounts: list[str] | None = None) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for acct in GENESIS_ACCOUNTS:
        mapping[dest20_hex(acct)] = acct
    if extra_accounts:
        for acct in extra_accounts:
            if ACCT_RE.match(acct.strip()):
                mapping[dest20_hex(acct)] = acct.strip()
    if NAME_STORE.exists():
        try:
            raw = json.loads(NAME_STORE.read_text(encoding="utf-8"))
            names = raw.keys() if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
            for n in names:
                if isinstance(n, str) and ACCT_RE.match(n.strip()):
                    mapping[dest20_hex(n)] = n.strip()
        except Exception:
            pass
    return mapping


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


def submit_base_deposit(dep: dict, credit_to: str, dry_run: bool = False) -> tuple[bool, str]:
    cmd = [
        str(CTL),
        "--addr", RPC,
        "submit-base-deposit",
        "--account", WATCHER,
        "--asset", dep["asset"],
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
        return True, "DRY_RUN: " + " ".join(cmd)
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    out = (proc.stdout + "\n" + proc.stderr).strip()
    if proc.returncode == 0 or "already resolved" in out.lower():
        return True, out
    return False, out


def load_state() -> dict:
    if STATE_FILE.exists():
        try:
            return json.loads(STATE_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"last_block": 0, "done": {}}


def save_state(st: dict) -> None:
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(st, indent=2) + "\n", encoding="utf-8")
    tmp.replace(STATE_FILE)


def verify_chain_id(rpc_url: str) -> None:
    cid = int(str(rpc_call(rpc_url, "eth_chainId", [])), 16)
    if cid != BASE_SEPOLIA_CHAIN_ID:
        raise RuntimeError(f"Refusing chain_id={cid}: expected Base Sepolia ({BASE_SEPOLIA_CHAIN_ID})")


def main() -> int:
    ap = argparse.ArgumentParser(description="Base Sepolia FalconBaseVault deposit watcher")
    ap.add_argument("--rpc", default=os.environ.get("BASE_SEPOLIA_RPC", "https://sepolia.base.org"))
    ap.add_argument("--vault", default=os.environ.get("BASE_VAULT_ADDR", ""))
    ap.add_argument("--usdc", default=os.environ.get("BASE_USDC_ADDR", ""))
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
        for lg in rc.get("logs") or []:
            if (lg.get("address") or "").lower() != vault:
                continue
            dep = parse_deposit_log(lg, args.usdc)
            if not dep:
                continue
            matched += 1
            credit_to = names.get(dep["dest20_raw"], "")
            if not credit_to and now <= dep["timestamp"] + DEPOSIT_EXPIRY_SECS:
                print(f"Deposit {dep['deposit_id']}: dest20 {dep['dest20']} unknown and not expired", file=sys.stderr)
                continue
            ok, msg = submit_base_deposit(dep, credit_to, dry_run=args.dry_run)
            print(f"deposit={dep['deposit_id']} ok={ok} {msg}")
        if matched == 0:
            print("No FalconBaseVault Deposit logs found in receipt", file=sys.stderr)
            return 1
        return 0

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
        while start <= safe:
            end = min(safe, start + LOG_CHUNK - 1)
            logs = rpc_call(
                args.rpc,
                "eth_getLogs",
                [{"address": vault, "topics": [DEPOSIT_TOPIC0], "fromBlock": hex(start), "toBlock": hex(end)}],
            )
            for lg in (logs or []):
                dep = parse_deposit_log(lg, args.usdc)
                if not dep or dep["deposit_id"] in st["done"]:
                    continue
                credit_to = names.get(dep["dest20_raw"], "")
                if not credit_to and now <= dep["timestamp"] + DEPOSIT_EXPIRY_SECS:
                    continue
                ok, msg = submit_base_deposit(dep, credit_to, dry_run=args.dry_run)
                print(f"[base-mint] id={dep['deposit_id'][:12]} asset={dep['asset']} amt={dep['amount']} to={credit_to or 'REFUND'} ok={ok} {msg}", flush=True)
                if ok and not args.dry_run:
                    st["done"][dep["deposit_id"]] = {"asset": dep["asset"], "amount": dep["amount"], "credit_to": credit_to}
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
