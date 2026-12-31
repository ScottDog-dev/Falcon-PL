#!/usr/bin/env python3
# Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
"""FM-37 live Stage 1 relayer: Falcon checkpoint -> STARK proof -> CheckpointBridge.

Each pass (pipelined):
  1. reads bridge state (frozen flag, latest submitted checkpoint, oldest pending checkpoint)
  2. finalizes any ready pending checkpoints via finalizeReady once their challenge window closes
  3. without waiting for pending checkpoints to finalize, fetches the next epoch (latest + 1)
     from a Falcon node (HTTP /checkpoint/<e> or `checkpoint_req` RPC) and checks 4-of-6 signatures
  4. writes the prover directory (header.json, committee/, sigs-*)
  5. runs fpl-stark-m3 (inner) and fpl-stark-wire2 (outer)
  6. registers new committee keys, then stageInner / stageAndVerify / submitCheckpoint

The private key is read from the environment variable named by --key-env and is
never printed. --dry-run simulates every transaction with eth_call / gas
estimate and broadcasts nothing.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
STAGE1 = HERE.parent
PROVER_SLOTS = [(1, "v2"), (2, "v3"), (4, "v5"), (5, "v6")]  # committee slots 1,2,4,5


def log(msg: str) -> None:
    print(time.strftime("%Y-%m-%d %H:%M:%S"), msg, flush=True)


def run(cmd, env=None, cwd=None, check=True):
    p = subprocess.run(cmd, env=env, cwd=cwd, text=True, capture_output=True)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd[:3])} failed ({p.returncode}):\n{p.stdout[-2000:]}\n{p.stderr[-2000:]}")
    return p


def to_int(x: str) -> int:
    return int(x.strip().split()[0], 0)


def cast(*args, rpc=None):
    cmd = ["cast", *args]
    if rpc:
        cmd += ["--rpc-url", rpc]
    return run(cmd).stdout.strip()


# ---------------------------------------------------------------- Falcon node

def fetch_http(base: str, epoch: int | None, daily: bool = False):
    if daily:
        path = "/daily-checkpoints/latest" if epoch is None else f"/daily-checkpoint/{epoch}"
    else:
        path = "/checkpoints/latest" if epoch is None else f"/checkpoint/{epoch}"
    with urllib.request.urlopen(base.rstrip("/") + path, timeout=20) as r:
        return json.loads(r.read().decode())


def fetch_rpc(addr: str, epoch: int | None):
    host, port = addr.rsplit(":", 1)
    req = {"type": "checkpoint_req"}
    if epoch is not None:
        req["epoch"] = epoch
    with socket.create_connection((host, int(port)), timeout=20) as s:
        s.sendall((json.dumps(req) + "\n").encode())
        buf = b""
        deadline = time.time() + 20
        while time.time() < deadline:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                if not line.strip():
                    continue
                try:
                    m = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if m.get("type") == "checkpoint":
                    return m["body"]
    raise RuntimeError(f"no checkpoint reply from {addr}")


def fetch_checkpoint(node: str, epoch: int | None, daily: bool = False):
    if node.startswith("http://") or node.startswith("https://"):
        return fetch_http(node, epoch, daily=daily)
    if node.startswith("file://"):  # offline fixture for tests
        base = Path(node[7:])
        p = base / ("latest.json" if epoch is None else f"epoch{epoch}.json")
        return json.loads(p.read_text())
    return fetch_rpc(node, epoch)


def falcon_pk_to_h_bytes(pk_hex: str) -> str:
    """Falcon-512 public key (897 B) -> 512 coefficients as u16 big-endian (1024 B),
    the encoding StarkW2CheckpointAdapter.registerKey expects."""
    pk = bytes.fromhex(pk_hex.removeprefix("0x"))
    if len(pk) == 1024:
        return "0x" + pk.hex()
    if len(pk) != 897 or pk[0] != 0x09:
        raise RuntimeError(f"unexpected Falcon public key ({len(pk)} bytes)")
    buf = pk[1:]
    coeffs, acc, acc_len, i = [], 0, 0, 0
    while len(coeffs) < 512:
        acc = ((acc << 8) | buf[i]) & 0xFFFFFFFF
        i += 1
        acc_len += 8
        if acc_len >= 14:
            acc_len -= 14
            w = (acc >> acc_len) & 0x3FFF
            if w >= 12289:
                raise RuntimeError("Falcon public key coefficient >= q")
            coeffs.append(w)
    return "0x" + b"".join(c.to_bytes(2, "big") for c in coeffs).hex()


# ---------------------------------------------------------------- bridge reads

def read_checkpoint(rpc: str, bridge: str, idx: int) -> dict:
    raw = cast("call", bridge, "checkpoint(uint256)((uint64,uint64,uint64,bytes32,bytes32,bytes32,uint64,bool,bool))", str(idx), rpc=rpc)
    parts = [x.strip().split()[0] for x in raw.strip("()").split(",")]
    return {
        "index": idx,
        "epoch": int(parts[0]),
        "height": int(parts[1]),
        "submitted_at": int(parts[6]),
        "finalized": parts[7] == "true",
        "frozen": parts[8] == "true",
    }


def bridge_state(rpc: str, bridge: str) -> dict:
    n = to_int(cast("call", bridge, "checkpointCount()(uint256)", rpc=rpc))
    latest = read_checkpoint(rpc, bridge, n - 1)
    frozen = cast("call", bridge, "frozen()(bool)", rpc=rpc).strip().lower() == "true"
    fin_idx = to_int(cast("call", bridge, "latestFinalizedIndex()(uint256)", rpc=rpc))
    next_pending = read_checkpoint(rpc, bridge, fin_idx + 1) if fin_idx + 1 < n else None
    return {
        "count": n,
        "latest": latest,
        "frozen": frozen or latest["frozen"],
        "latest_finalized_index": fin_idx,
        "pending_count": (n - 1) - fin_idx,
        "next_pending": next_pending,
    }


def chain_time(rpc: str) -> int:
    return to_int(cast("block", "latest", "--field", "timestamp", rpc=rpc))


def window(rpc: str, bridge: str) -> int:
    return to_int(cast("call", bridge, "challengeWindow()(uint256)", rpc=rpc))


# ---------------------------------------------------------------- prover dir

def export_prover_dir(cp: dict, out: Path) -> None:
    if out.exists():
        shutil.rmtree(out)
    (out / "committee").mkdir(parents=True)
    keys = cp["committee_public_keys"]
    if len(keys) != 6 or len(cp["committee"]) != 6:
        raise RuntimeError("checkpoint committee must have 6 members")
    for slot, k in enumerate(keys):
        (out / "committee" / f"v{slot + 1}.pub.json").write_text(
            json.dumps({"id": k["id"], "pk_hex": k["pk_hex"].removeprefix("0x")})
        )
    sigs = {s["validator_id"]: s["signature"] for s in cp["signatures"]}
    missing = []
    for slot, name in PROVER_SLOTS:
        vid = cp["committee"][slot]
        if vid not in sigs:
            missing.append(f"slot {slot} ({vid})")
            continue
        d = out / f"sigs-{slot}"
        d.mkdir()
        (d / f"{name}.json").write_text(json.dumps({"id": vid, "sig_hex": sigs[vid].removeprefix("0x")}))
    if missing:
        raise RuntimeError(
            "prover needs signatures from committee slots 1,2,4,5; missing " + ", ".join(missing)
        )
    st = cp["statement"]
    (out / "header.json").write_text(json.dumps({
        "height": int(st["height"]),
        "parent": st["parent"],
        "hash": st["hash"],
        "network": int(st["network"]),
    }))


def prove(args, hdr_dir: Path, work: Path, epoch: int) -> Path:
    work.mkdir(parents=True, exist_ok=True)
    inner = work / f"inner_epoch{epoch}.txt"
    # Daily Ethereum and hourly Base proofs for the same epoch have different signers.
    prefix = "eth_daily_relayer_epoch" if args.daily_stride > 1 else "relayer_epoch"
    proof = STAGE1 / "proofs" / f"{prefix}{epoch}.json"
    if args.reuse_proof and proof.exists():
        log(f"reusing existing proof {proof}")
        return proof
    env = dict(os.environ, FPL_HASH="poseidon", FPL_AGG="1", FPL_HEADERS=str(hdr_dir))
    t0 = time.time()
    p = run([args.m3, "wire", "10", "8", "26", "--dump2", str(inner)], env=env)
    (work / f"m3_epoch{epoch}.log").write_text(p.stdout + p.stderr)
    if "tests_failed=0" not in p.stdout:
        raise RuntimeError(f"inner prover did not report tests_failed=0 (see {work}/m3_epoch{epoch}.log)")
    log(f"inner proof epoch={epoch} {time.time() - t0:.1f}s")
    t0 = time.time()
    p = run([args.wire2, str(inner), "12", "32", "6", str(proof), "--chunks", "1"])
    (work / f"w2_epoch{epoch}.log").write_text(p.stdout + p.stderr)
    log(f"outer proof epoch={epoch} {time.time() - t0:.1f}s -> {proof}")
    return proof


# ---------------------------------------------------------------- transactions

def forge_phase(args, phase: str, env_extra: dict) -> list[dict]:
    env = dict(os.environ)
    env.update({k: str(v) for k, v in env_extra.items()})
    env["PHASE"] = phase
    env.update({"STARK": args.stark, "BATCH": args.batch, "ADAPTER": args.adapter, "BRIDGE": args.bridge})
    cmd = ["forge", "script", "script/LiveRelayer.s.sol:LiveRelayer", "--rpc-url", args.rpc,
           "--skip-simulation", "--gas-limit", str(args.gas_limit)]
    key = os.environ.get(args.key_env, "")
    if args.dry_run:
        cmd.append("--sender")
        cmd.append(args.sender or (cast("wallet", "address", "--private-key", key) if key else "0x0000000000000000000000000000000000000001"))
    else:
        if not key:
            raise RuntimeError(f"{args.key_env} is not set")
        cmd += ["--private-key", key, "--broadcast", "--slow"]
    p = run(cmd, env=env, cwd=STAGE1, check=False)
    out = p.stdout + p.stderr
    if key:
        out = out.replace(key, "[redacted]")
    if p.returncode != 0:
        raise RuntimeError(f"phase {phase} failed:\n{out[-3000:]}")
    rows = []
    if not args.dry_run:
        chain = cast("chain-id", rpc=args.rpc)
        b = STAGE1 / "broadcast" / "LiveRelayer.s.sol" / chain / "run-latest.json"
        d = json.loads(b.read_text())
        for t, r in zip(d["transactions"], d["receipts"]):
            rows.append({
                "function": (t.get("function") or t.get("transactionType") or "").split("(")[0],
                "hash": r["transactionHash"],
                "gasUsed": int(r["gasUsed"], 16),
                "status": r["status"],
            })
            log(f"  tx {rows[-1]['function']} {rows[-1]['hash']} gas={rows[-1]['gasUsed']} status={rows[-1]['status']}")
            if r["status"] != "0x1":
                raise RuntimeError(f"transaction failed: {rows[-1]}")
    else:
        log(f"  dry-run {phase}: simulation ok")
    return rows


def unregistered_keys(args, cp: dict) -> list[str]:
    out = []
    for k in cp["committee_public_keys"]:
        pk = falcon_pk_to_h_bytes(k["pk_hex"])[2:]
        kh = cast("keccak", "0x" + pk)
        leaf = to_int(cast("call", args.adapter, "leafOf(bytes32)(uint256)", kh, rpc=args.rpc))
        if leaf == 0:
            out.append("0x" + pk)
    return out


def finalize_ready(args, latest: dict) -> bool:
    # Index 0 is the genesis checkpoint (already finalized). Its epoch is initialEpoch, which is
    # not necessarily 0 on live Falcon testnet, so key off the index rather than the epoch.
    if latest["index"] == 0 or latest["finalized"] or latest["frozen"]:
        return False
    return chain_time(args.rpc) >= latest["submitted_at"] + window(args.rpc, args.bridge)


def one_pass(args, state: dict) -> bool:
    """Returns True if something was done (finalized or submitted)."""
    bs = bridge_state(args.rpc, args.bridge)
    latest = bs["latest"]
    next_pending = bs["next_pending"]
    log(
        f"bridge latest epoch={latest['epoch']} finalized={latest['finalized']} "
        f"pending={bs['pending_count']} frozen={bs['frozen']}"
    )
    if bs["frozen"]:
        log("bridge is frozen; stopping for operator review")
        return False

    did_work = False
    if next_pending is not None:
        win = window(args.rpc, args.bridge)
        now_chain = chain_time(args.rpc)
        if now_chain >= next_pending["submitted_at"] + win:
            log(f"finalizing ready pending checkpoint(s) starting at epoch {next_pending['epoch']}")
            state.setdefault("txs", []).extend(forge_phase(args, "finalize_ready", {"MAX_FINALIZE": 32}))
            did_work = True
        else:
            left = next_pending["submitted_at"] + win - now_chain
            log(f"oldest pending epoch {next_pending['epoch']} challenge window closes in {max(left, 0)}s")

    # Daily / throttled cadence (used by Ethereum Sepolia to post once a day).
    if args.min_post_interval > 0:
        elapsed = chain_time(args.rpc) - latest["submitted_at"]
        if elapsed < args.min_post_interval:
            log(f"daily throttle: {args.min_post_interval - elapsed}s until next post window")
            return did_work

    if args.daily_stride > 1:
        # Daily cadence: always the next multiple of the stride above the last posted epoch.
        # The deploy anchor (e.g. epoch 1316) is not itself a multiple of the stride, so this
        # must not depend on latest % stride == 0, and must never fall back to hourly epochs.
        nxt_daily = (latest["epoch"] // args.daily_stride + 1) * args.daily_stride
        try:
            cp = fetch_checkpoint(args.node, nxt_daily, daily=True)
        except Exception:
            cp = {}
        # Before activation no daily checkpoints exist. Start at the first one the
        # node created after activation, without ever switching to hourly checkpoints.
        later = cp.get("next_daily_epoch")
        if not cp.get("found") and later is not None and int(later) > nxt_daily:
            later = int(later)
            if later % args.daily_stride == 0:
                nxt_daily = later
                cp = fetch_checkpoint(args.node, nxt_daily, daily=True)
        if cp.get("found"):
            nxt = nxt_daily
        else:
            log(f"daily epoch {nxt_daily} not available yet (latest daily: {cp.get('latest_daily_epoch')})")
            return did_work
    else:
        # Pipelined submission: do not wait for earlier pending checkpoints to finalize.
        nxt = latest["epoch"] + 1
        cp = fetch_checkpoint(args.node, nxt)
        if not cp.get("found"):
            log(f"epoch {nxt} not available on the Falcon node yet (latest there: {cp.get('latest_epoch')})")
            return did_work
    if int(cp["epoch"]) != nxt:
        raise RuntimeError(f"node returned epoch {cp['epoch']} for requested {nxt}")
    if not cp.get("threshold_met"):
        log(f"epoch {nxt}: {cp.get('signature_count')} signatures, waiting for 4-of-6")
        return False
    log(f"epoch {nxt} h={cp['height']} sigs={cp['signature_count']} committee_root={cp['committee_root']}")
    if args.daily_stride > 1:
        raw_cp = cast("call", args.bridge, "checkpoint(uint256)((uint64,uint64,uint64,bytes32,bytes32,bytes32,uint64,bool,bool))", str(latest["index"]), rpc=args.rpc)
        expected = raw_cp.replace("(", "").replace(")", "").split(",")[5].strip().lower()
        actual = "0x" + str(cp["committee_root"]).lower().removeprefix("0x")
        if actual != expected:
            log(f"daily epoch {nxt}: committee root {actual} does not match bridge {expected}; not proving")
            return did_work
    hdr = Path(args.work) / f"epoch{nxt}" / f"h{cp['height']}"
    export_prover_dir(cp, hdr)
    proof = prove(args, hdr, Path(args.work) / "proofs", nxt)
    new_keys = unregistered_keys(args, cp)
    if new_keys:
        log(f"registering {len(new_keys)} new committee key(s)")
        state.setdefault("txs", []).extend(forge_phase(args, "register", {"KEYS": ";".join(new_keys)}))
    opens = cp["opens"]
    env = {
        "PROOF": f"proofs/{proof.name}",
        "EPOCH": nxt,
        "HEIGHT": cp["height"],
        "MMR_SIZE": cp["mmr_size"],
        "LEDGER_HASH": cp["ledger_hash"],
        "MMR_ROOT": cp["header_mmr_root"],
        "NEXT_ROOT": cp["next_committee_root"],
        "INNER": opens["inner_hash"],
        "SEAL_NEXT": opens["next_committee_root"],
        "CLAIM": opens["claim_root"],
    }
    state.setdefault("txs", []).extend(forge_phase(args, "epoch", env))
    log(f"epoch {nxt} submitted" + (" (dry-run)" if args.dry_run else ""))
    return True


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--node", required=True, help="Falcon node: http://host:port (checkpoint HTTP) or host:port (RPC line)")
    ap.add_argument("--rpc", required=True, help="Base RPC URL")
    ap.add_argument("--bridge", required=True)
    ap.add_argument("--stark", required=True)
    ap.add_argument("--batch", required=True)
    ap.add_argument("--adapter", required=True)
    ap.add_argument("--m3", default=os.environ.get("FPL_STARK_M3", "fpl-stark-m3"))
    ap.add_argument("--wire2", default=os.environ.get("FPL_STARK_WIRE2", "fpl-stark-wire2"))
    ap.add_argument("--work", default=str(STAGE1 / "relayer-work"))
    ap.add_argument("--key-env", default="RELAYER_PRIVATE_KEY")
    ap.add_argument("--sender", default="", help="dry-run sender address")
    ap.add_argument("--gas-limit", type=int, default=250_000_000)
    ap.add_argument("--dry-run", action="store_true", help="simulate only; broadcast nothing")
    ap.add_argument("--once", action="store_true", help="one pass, then exit")
    ap.add_argument("--interval", type=int, default=60, help="loop sleep seconds")
    ap.add_argument("--daily-stride", type=int, default=1, help="epoch stride for daily checkpoints (20 for Ethereum Sepolia)")
    ap.add_argument("--min-post-interval", type=int, default=0, help="minimum seconds between checkpoint posts (86400 for daily Ethereum)")
    ap.add_argument("--reuse-proof", action="store_true", help="reuse proofs/relayer_epoch<N>.json if present")
    ap.add_argument("--summary", default="", help="write a JSON summary of transactions")
    args = ap.parse_args()
    Path(args.work).mkdir(parents=True, exist_ok=True)
    state: dict = {"dry_run": args.dry_run, "txs": []}
    rc = 0
    while True:
        did_work = False
        try:
            did_work = one_pass(args, state)
        except Exception as e:  # keep the loop alive; report
            log(f"error: {e}")
            rc = 1
            if args.once:
                break
        if args.once:
            break
        if did_work:
            # Catch up back-to-back without sleeping when more epochs or finalizations are ready.
            time.sleep(2)
            continue
        time.sleep(max(args.interval, 5))
    if args.summary:
        Path(args.summary).write_text(json.dumps(state, indent=1))
    return rc


if __name__ == "__main__":
    sys.exit(main())
