#!/usr/bin/env python3
# Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
"""Deploy Falcon Ethereum Sepolia daily PQ bridge stack using live RPC eth_estimateGas."""
import argparse, json, os, subprocess, sys, time
from pathlib import Path

def run(cmd, env=None):
    p = subprocess.run(cmd, env=env, text=True, capture_output=True)
    if p.returncode != 0:
        raise RuntimeError(f"cmd failed: {' '.join(cmd[:5])}\nSTDOUT: {p.stdout[-1500:]}\nSTDERR: {p.stderr[-1500:]}")
    return p.stdout.strip()

def get_nonce(rpc, addr):
    return int(run(["cast", "nonce", addr, "--rpc-url", rpc]))

def wait_for_nonce(rpc, addr, want):
    for _ in range(30):
        n = get_nonce(rpc, addr)
        if n >= want:
            return n
        time.sleep(2)
    return get_nonce(rpc, addr)

def forge_create(contract, rpc, pk_env, addr_self, nonce, ctor_args=None, libs=None):
    cmd = ["forge", "create", contract, "--rpc-url", rpc, "--private-key", os.environ[pk_env], "--nonce", str(nonce), "--broadcast", "--json"]
    if libs:
        for l in libs:
            cmd += ["--libraries", l]
    if ctor_args:
        cmd += ["--constructor-args", *[str(a) for a in ctor_args]]
    out = run(cmd)
    jstart = out.find("{")
    data = json.loads(out[jstart:])
    txh = data["transactionHash"]
    addr = data["deployedTo"]
    rcpt = json.loads(run(["cast", "receipt", txh, "--rpc-url", rpc, "--json"]))
    gas = int(rcpt["gasUsed"], 16) if isinstance(rcpt["gasUsed"], str) else int(rcpt["gasUsed"])
    eff = int(rcpt.get("effectiveGasPrice", "0x0"), 16) if isinstance(rcpt.get("effectiveGasPrice", 0), str) else int(rcpt.get("effectiveGasPrice", 0))
    wait_for_nonce(rpc, addr_self, nonce + 1)
    return addr, txh, gas, eff

def deploy_periodic(vals, rpc, pk_env, addr_self, nonce):
    hex_body = "".join(f"{int(str(v), 0):064x}" for v in vals)
    initcode = "0x61300180600c6000396000f300" + hex_body
    out = run(["cast", "send", "--rpc-url", rpc, "--private-key", os.environ[pk_env], "--nonce", str(nonce), "--create", initcode, "--json"])
    jstart = out.find("{")
    rcpt = json.loads(out[jstart:])
    if int(rcpt["status"], 16) != 1:
        raise RuntimeError(f"periodic deploy reverted: {rcpt}")
    addr = rcpt["contractAddress"]
    txh = rcpt["transactionHash"]
    gas = int(rcpt["gasUsed"], 16)
    eff = int(rcpt.get("effectiveGasPrice", "0x0"), 16)
    wait_for_nonce(rpc, addr_self, nonce + 1)
    return addr, txh, gas, eff

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rpc", required=True)
    ap.add_argument("--pk-env", default="DEPLOYER_PRIVATE_KEY")
    ap.add_argument("--params", default="proofs/verifier_params.json")
    ap.add_argument("--network", type=int, default=2300)
    ap.add_argument("--window", type=int, default=21600)
    ap.add_argument("--genesis-epoch", type=int, required=True)
    ap.add_argument("--genesis-height", type=int, required=True)
    ap.add_argument("--genesis-mmr-size", type=int, required=True)
    ap.add_argument("--genesis-hash", required=True)
    ap.add_argument("--genesis-mmr", required=True)
    ap.add_argument("--genesis-committee", required=True)
    ap.add_argument("--usdc", default="0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238")
    ap.add_argument("--existing-libs", default="")
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    cid = int(run(["cast", "chain-id", "--rpc-url", args.rpc]))
    if cid == 1:
        sys.exit("Refusing to deploy on Ethereum mainnet (chainId=1)")

    addr_self = run(["cast", "wallet", "address", "--private-key", os.environ[args.pk_env]])
    nonce = get_nonce(args.rpc, addr_self)
    print(f"deployer={addr_self} chainId={cid} starting_nonce={nonce}", flush=True)

    vp = json.loads(Path(args.params).read_text())
    deployed = {}
    txs = {}
    total_gas = 0
    total_wei = 0

    def rec(name, res):
        nonlocal total_gas, total_wei, nonce
        addr, txh, gas, eff = res
        deployed[name] = addr
        txs[name] = {"tx": txh, "gas": gas, "effectiveGasPrice": eff}
        total_gas += gas
        total_wei += gas * eff
        nonce += 1
        print(f"{name:26s} {addr}  tx={txh}  gas={gas:,}", flush=True)
        return addr

    existing = json.loads(args.existing_libs) if args.existing_libs else {}
    libs = []
    for lib in ["StarkW2Hdr", "StarkW2Sig", "StarkW2Sample", "StarkW2Ood", "StarkW2Inner"]:
        if lib in existing:
            addr = existing[lib]
            deployed[lib] = addr
            print(f"{lib:26s} {addr}  (reused)", flush=True)
        else:
            addr = rec(lib, forge_create(f"src/StarkVerifierW2.sol:{lib}", args.rpc, args.pk_env, addr_self, nonce))
        libs.append(f"src/StarkVerifierW2.sol:{lib}:{addr}")

    perA = rec("periodicA", deploy_periodic(vp["periodicA"], args.rpc, args.pk_env, addr_self, nonce))
    perB = rec("periodicB", deploy_periodic(vp["periodicB"], args.rpc, args.pk_env, addr_self, nonce))

    bind_w = "[" + ",".join(str(x) for x in vp["bind"]) + "]"
    bind_c = "[" + ",".join(str(x) for x in vp["bindConst"]) + "]"
    stark = rec("StarkVerifierW2", forge_create(
        "src/StarkVerifierW2.sol:StarkVerifierW2", args.rpc, args.pk_env, addr_self, nonce,
        ctor_args=[vp["logT"], vp["logBlowup"], vp["nQueries"], vp["powBits"], perA, perB, vp["rootPre"], vp["logC"], bind_w, bind_c],
        libs=libs,
    ))
    batcher = rec("StarkW2Batch", forge_create("src/StarkW2Batch.sol:StarkW2Batch", args.rpc, args.pk_env, addr_self, nonce))
    adapter = rec("StarkW2CheckpointAdapter", forge_create(
        "src/StarkW2CheckpointAdapter.sol:StarkW2CheckpointAdapter", args.rpc, args.pk_env, addr_self, nonce,
        ctor_args=[stark, args.network],
    ))
    mmr = rec("MmrVerify", forge_create("src/MmrVerify.sol:MmrVerify", args.rpc, args.pk_env, addr_self, nonce))
    bridge = rec("EthCheckpointBridge", forge_create(
        "src/EthCheckpointBridge.sol:EthCheckpointBridge", args.rpc, args.pk_env, addr_self, nonce,
        ctor_args=[adapter, mmr, args.window, args.genesis_height, args.genesis_mmr_size, args.genesis_hash, args.genesis_mmr, args.genesis_committee, args.genesis_epoch],
    ))
    vault = rec("FalconEthVault", forge_create(
        "src/FalconEthVault.sol:FalconEthVault", args.rpc, args.pk_env, addr_self, nonce,
        ctor_args=[bridge, args.usdc],
    ))

    summary = {
        "chainId": cid,
        "genesisEpoch": args.genesis_epoch,
        "genesisHeight": args.genesis_height,
        "genesisMmrSize": args.genesis_mmr_size,
        "contracts": deployed,
        "transactions": txs,
        "totalGasThisRun": total_gas,
        "totalEthThisRun": total_wei / 1e18,
    }
    print(f"TOTAL GAS (this run): {total_gas:,}  TOTAL ETH: {total_wei / 1e18:.9f}", flush=True)
    if args.out:
        Path(args.out).write_text(json.dumps(summary, indent=2))

if __name__ == "__main__":
    main()
