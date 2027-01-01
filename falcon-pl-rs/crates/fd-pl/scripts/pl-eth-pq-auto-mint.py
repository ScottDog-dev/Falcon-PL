#!/usr/bin/env python3
# Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
"""Ethereum Sepolia (chain 11155111) FalconEthVault Deposit watcher -> Falcon EthPqDeposit.

Scans FalconEthVault Deposit(bytes32,address,bytes20,address,uint256,uint64)
logs on Ethereum Sepolia (never touches Base Sepolia or legacy Sepolia v3) and
submits TxBody::EthPqDeposit via `falcon-pl-ctl submit-eth-pq-deposit`.

- Mints ETH (fETH) and USDC (fUSDC) on Falcon once v2.11.34 activates.
- Before activation, unresolved deposits remain in state["pending"] and are
  retried automatically on every poll loop without ever being dropped.
- PoolFunded events (e.g. legacy v3 recovery funds) are ignored (never minted).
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

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pl_watcher_submit as pws  # noqa: E402

ETH_SEPOLIA_CHAIN_ID = 11155111
DEPOSIT_TOPIC0 = "0xe7783c72791736d4d8af95660d4367bed2f98d8331a095422373e557a4318728"
DEPOSIT_EXPIRY_SECS = 3 * 86_400

ROOT = Path(os.environ.get("PL_ROOT", str(Path.home() / "falcon-pl-public-testnet-2300")))
CTL = Path(os.environ.get("FPL_CTL", str(ROOT / "bin/falcon-pl-ctl")))
RPC = os.environ.get("FPL_RPC", "127.0.0.1:19301")
CHECKPOINT_HTTP = os.environ.get("FPL_CHECKPOINT_HTTP", "http://127.0.0.1:19490")
KEYS = os.environ.get("FPL_KEYS", str(ROOT / "keys"))
WATCHER = os.environ.get("FPL_ETH_WATCHER_ACCOUNT", "watcher-eth").strip() or "watcher-eth"
SCHEME = os.environ.get("FPL_SCHEME", "falcon-512")
NETWORK_ID = os.environ.get("FPL_NETWORK_ID", "2300")
NAME_STORE = Path(os.environ.get("FALCON_PL_NAME_STORE", str(ROOT / "run/name-reservations.json")))
STATE_FILE = Path(os.environ.get("ETH_PQ_MINT_STATE", str(ROOT / "run/eth-pq-mint-state.json")))
POLL_SEC = int(os.environ.get("ETH_POLL_SEC", "15"))
LOG_CHUNK = int(os.environ.get("ETH_LOG_CHUNK", "2000"))
MIN_CONFS = int(os.environ.get("ETH_MIN_CONFS", "2"))
MAX_UNCONFIRMED = int(os.environ.get("ETH_MAX_UNCONFIRMED", "12"))
RETRY_MAX_SECS = int(os.environ.get("ETH_RETRY_MAX_SECS", "600"))

GENESIS_ACCOUNTS = (
    "alice", "bob", "carol", "dave", "sally", "faucet", "treasury", "watcher-browser", "watcher-eth"
)
ACCT_RE = re.compile(r"^[A-Za-z0-9._-]{2,64}$")


def log(msg: str) -> None:
    print(time.strftime("%Y-%m-%d %H:%M:%S"), "[eth-pq-auto-mint]", msg, flush=True)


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


def load_name_map() -> dict[str, str]:
    mapping: dict[str, str] = {}
    for acct in GENESIS_ACCOUNTS:
        mapping[dest20_hex(acct)] = acct
    if NAME_STORE.exists():
        try:
            raw = json.loads(NAME_STORE.read_text(encoding="utf-8"))
            items = list(raw.keys()) if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
            for entry in items:
                name = entry.get("name") if isinstance(entry, dict) else entry
                if isinstance(name, str) and ACCT_RE.match(name.strip().lower()):
                    n = name.strip().lower()
                    mapping[dest20_hex(n)] = n
        except Exception:
            pass
    return mapping


def resolve_dest20(dest20_raw: str, name_map: dict[str, str]) -> str:
    d = dest20_raw.lower().removeprefix("0x")
    if d in name_map:
        return name_map[d]
    try:
        with urllib.request.urlopen(CHECKPOINT_HTTP.rstrip("/") + f"/resolve-dest20/{d}", timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        if isinstance(data, dict) and data.get("found"):
            acct = str(data.get("account") or "").strip().lower()
            if ACCT_RE.match(acct) and dest20_hex(acct) == d:
                return acct
    except Exception:
        pass
    return ""


def parse_deposit_log(entry: dict, usdc_addr: str) -> dict | None:
    topics = entry.get("topics") or []
    if len(topics) < 3 or topics[0].lower() != DEPOSIT_TOPIC0:
        return None
    data = bytes.fromhex(entry["data"].removeprefix("0x"))
    if len(data) < 128:
        return None
    deposit_id = topics[1].lower().removeprefix("0x")
    sender = "0x" + topics[2][-40:].lower()
    dest20 = data[0:20].hex()
    token = "0x" + data[44:64].hex()
    amount = int.from_bytes(data[64:96], "big")
    ts = int.from_bytes(data[96:128], "big")
    if token == "0x0000000000000000000000000000000000000000":
        asset = "ETH"
    elif token.lower() == usdc_addr.lower():
        asset = "USDC"
    else:
        return None
    return {
        "deposit_id": deposit_id,
        "sender": sender,
        "dest20": dest20,
        "asset": asset,
        "amount": amount,
        "timestamp": ts,
        "block": int(entry["blockNumber"], 16),
        "tx_hash": entry.get("transactionHash", ""),
    }


def submit_eth_pq_deposit(dep: dict, credit_to: str) -> tuple[str, str]:
    cmd = [
        str(CTL), "--addr", RPC, "submit-eth-pq-deposit",
        "--account", WATCHER,
        "--asset", dep["asset"],
        "--deposit-id", dep["deposit_id"],
        "--sender", dep["sender"],
        "--dest20", dep["dest20"],
        "--credit-to", credit_to,
        "--amount", str(dep["amount"]),
        "--deposit-timestamp", str(dep["timestamp"]),
        "--eth-block", str(dep["block"]),
        "--tx-hash", dep["tx_hash"],
        "--scheme", SCHEME,
        "--keys-dir", KEYS,
        "--network-id", NETWORK_ID,
    ]
    # Serialize with the Base watcher (same watcher-eth account) and only
    # count the deposit done once it is applied on chain. The old check looked
    # for '"accepted": true', which the current ctl never prints
    # ({"type": "ok", "msg": "accepted"}), so already-minted deposits were
    # resubmitted every poll and kept evicting Base deposits at the same sequence.
    return pws.submit_confirmed(cmd, ctl=CTL, rpc=RPC, account=WATCHER, root=ROOT)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--daemon", action="store_true")
    ap.add_argument("--vault", required=True)
    ap.add_argument("--usdc", required=True)
    ap.add_argument("--rpc", required=True)
    ap.add_argument("--from-block", type=int, default=0)
    args = ap.parse_args()

    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    state = json.loads(STATE_FILE.read_text()) if STATE_FILE.exists() else {"last_block": args.from_block, "done": {}, "pending": {}}
    if args.from_block > state.get("last_block", 0):
        state["last_block"] = args.from_block

    log(f"watching FalconEthVault={args.vault} usdc={args.usdc} from_block={state['last_block']}")
    while True:
        try:
            head = int(rpc_call(args.rpc, "eth_blockNumber", []), 16)
            safe = max(0, head - MIN_CONFS)
            cur = int(state.get("last_block", 0))
            while cur < safe:
                to_blk = min(safe, cur + LOG_CHUNK)
                logs = rpc_call(args.rpc, "eth_getLogs", [{
                    "address": args.vault,
                    "topics": [DEPOSIT_TOPIC0],
                    "fromBlock": hex(cur + 1),
                    "toBlock": hex(to_blk),
                }])
                for entry in logs:
                    dep = parse_deposit_log(entry, args.usdc)
                    if dep and dep["deposit_id"] not in state["done"]:
                        state["pending"][dep["deposit_id"]] = dep
                        log(f"detected deposit {dep['deposit_id'][:12]} asset={dep['asset']} amount={dep['amount']} block={dep['block']}")
                cur = to_blk
                state["last_block"] = cur

            name_map = load_name_map()
            now_s = int(time.time())
            for did, dep in list(state["pending"].items()):
                credit_to = resolve_dest20(dep["dest20"], name_map)
                expired = now_s > dep["timestamp"] + DEPOSIT_EXPIRY_SECS
                if not credit_to and not expired:
                    continue
                if int(dep.get("next_try", 0)) > now_s:
                    continue
                status, msg = submit_eth_pq_deposit(dep, "" if expired else credit_to)
                if status in (pws.APPLIED, pws.RESOLVED):
                    state["done"][did] = {"asset": dep["asset"], "amount": dep["amount"], "credit_to": "" if expired else credit_to, "status": status}
                    state["pending"].pop(did, None)
                    log(f"resolved deposit {did[:12]} credit_to={credit_to or 'REFUND'} status={status}")
                else:
                    tries = int(dep.get("tries", 0)) + 1
                    dep["tries"] = tries
                    dep["next_try"] = now_s + min(RETRY_MAX_SECS, 15 * (2 ** min(tries, 10)))
                    if status == pws.UNCONFIRMED and tries >= MAX_UNCONFIRMED:
                        state.setdefault("stuck", {})[did] = dict(dep, last_output=msg[-400:])
                        state["pending"].pop(did, None)
                        log(f"deposit {did[:12]} NEEDS OPERATOR: accepted {tries}x but never applied")
                    else:
                        log(f"deferring deposit {did[:12]} ({status}, try {tries}): {msg[-300:]}")

            STATE_FILE.write_text(json.dumps(state, indent=2))
        except Exception as e:
            log(f"poll error: {e}")

        if not args.daemon:
            break
        time.sleep(POLL_SEC)
    return 0


if __name__ == "__main__":
    sys.exit(main())
