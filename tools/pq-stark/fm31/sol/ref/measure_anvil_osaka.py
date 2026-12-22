"""Measure exact deployment gas, contract runtime sizes, tx calldata sizes, and tx gas on local anvil --hardfork osaka."""
import json
import os
import re
import signal
import struct
import subprocess
import time
import urllib.request

RPC = "http://127.0.0.1:18545"
PK = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
SENDER = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
ENV = dict(os.environ, PATH="/home/box/.foundry/bin:" + os.environ.get("PATH", ""))

PRE_ROOT_LB8 = "0x60fc023bc8f5c3c8729e1e36fe77fae427d8f246250d6836cdb1d864f884f97d"
PRE_ROOT_LB5 = "0x19355fccd2d97d561c30c8a011a63285377a576807d74b6cff277cb020b41428"

meta8 = dict(line.split("=", 1) for line in open("/workspace/fm31/sol/vectors_lb8/meta.txt") if "=" in line)
FRI_SEED_LB8 = meta8["FRI_SEED"].strip()
seeds_sol = open("/workspace/fm31/sol/src/FM31Seeds.sol").read()
FRI_SEED_LB5 = "0x" + re.search(r'FRI_SEED\s*=\s*hex"([0-9a-fA-F]+)"', seeds_sol).group(1)

STATE_TUPLE = "(bytes32,address,uint8,uint32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint256,uint256,uint256,uint256,uint256,uint256[6],bytes32[6],uint256,uint256[36],uint256[36],uint256[])"


def rpc(method, params=None):
    req = urllib.request.Request(
        RPC,
        data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        res = json.loads(resp.read().decode())
    if "error" in res:
        raise RuntimeError(f"RPC {method} error: {res['error']}")
    return res["result"]


def load_parts(dirp):
    proof = open(f"{dirp}/honest_proof.bin", "rb").read()
    anc_raw = open(f"{dirp}/public_anchors.bin", "rb").read()
    anchors = list(struct.unpack("<131I", anc_raw))

    def batch_end(off):
        nQ, nM = struct.unpack_from("<HH", proof, off)
        off += 4
        for _ in range(nQ):
            for _ in range(nM):
                (w,) = struct.unpack_from("<H", proof, off)
                off += 2 + w * 4
        (nS,) = struct.unpack_from("<I", proof, off)
        return off + 4 + nS * 32

    o0 = 55900
    o1 = batch_end(o0)
    o2 = batch_end(o1)
    o3 = batch_end(o2)
    oC = batch_end(o3)
    return {
        "hdr": proof[:o0],
        "batches": [proof[o0:o1], proof[o1:o2], proof[o2:o3], proof[o3:oC]],
        "commit": proof[oC:],
        "anchors": anchors,
    }


def encode_bytes(b: bytes) -> bytes:
    pad = (32 - (len(b) % 32)) % 32
    return len(b).to_bytes(32, "big") + b + (b"\x00" * pad)


def encode_bytes_array(arr) -> bytes:
    n = len(arr)
    encoded_elems = [encode_bytes(x) for x in arr]
    offsets = []
    cur = n * 32
    for e in encoded_elems:
        offsets.append(cur.to_bytes(32, "big"))
        cur += len(e)
    return n.to_bytes(32, "big") + b"".join(offsets) + b"".join(encoded_elems)


def sig(s):
    return subprocess.check_output(["cast", "sig", s], env=ENV).decode().strip()


def deploy_contract(name, sol_path, ctor_args=None):
    cmd = [
        "forge", "create", "--root", "/workspace/fm31/sol",
        "--rpc-url", RPC, "--private-key", PK, "--broadcast", "--json",
        f"{sol_path}:{name}",
    ]
    if ctor_args:
        cmd += ["--constructor-args"] + ctor_args
    out = subprocess.check_output(cmd, env=ENV, stderr=subprocess.PIPE).decode()
    j = json.loads(out)
    addr = j["deployedTo"]
    txh = j["transactionHash"]
    rcpt = rpc("eth_getTransactionReceipt", [txh])
    code = rpc("eth_getCode", [addr, "latest"])
    rt_bytes = (len(code) - 2) // 2
    gas_used = int(rcpt["gasUsed"], 16)
    print(f"DEPLOY {name:28s}: runtime={rt_bytes:6d} B (<=24576:{rt_bytes<=24576}) gas={gas_used:10,d}")
    return addr, rt_bytes, gas_used


def send_tx(to_addr, calldata_hex, label):
    cd_bytes = (len(calldata_hex) - 2) // 2
    est_gas = int(rpc("eth_estimateGas", [{"from": SENDER, "to": to_addr, "data": calldata_hex}]), 16)
    if cd_bytes > 131072 or est_gas > 16777216:
        print(f"  {label:32s}: EXCEEDS OSAKA calldata={cd_bytes:7,d} B (<=128KB:{cd_bytes<=131072}) est_gas={est_gas:10,d} (<=16.77M:{est_gas<=16777216})")
        return None
    txh = rpc("eth_sendTransaction", [{"from": SENDER, "to": to_addr, "data": calldata_hex, "gas": hex(min(16777216, est_gas + 100000))}])
    rcpt = None
    for _ in range(100):
        rcpt = rpc("eth_getTransactionReceipt", [txh])
        if rcpt is not None:
            break
        time.sleep(0.05)
    if rcpt is None:
        print(f"  {label:32s}: NOT MINED calldata={cd_bytes:7,d} B est_gas={est_gas:10,d}")
        return None
    status = int(rcpt["status"], 16)
    gas_used = int(rcpt["gasUsed"], 16)
    print(f"  {label:32s}: PASS status={status} calldata={cd_bytes:7,d} B (<=128KB:{cd_bytes<=131072}) gas={gas_used:10,d} (<=16.77M:{gas_used<=16777216})")
    assert status == 1
    return {"gas": gas_used, "calldata": cd_bytes}


def run_plan(label, vaddr, parts, plan, nonce):
    print(f"\n=== PLAN: {label} ({len(plan)} txs) ===")
    start_sel = sig("startSession(bytes,uint32[131],uint256,uint8,bytes[])")
    air_sel   = sig(f"verifyAirConstraints(bytes32,{STATE_TUPLE},bytes,uint32[131],uint8,bytes[])")
    cont_sel  = sig(f"continueSession(bytes32,{STATE_TUPLE},uint8,bytes[])")
    fin_sel   = sig(f"finalizeSession(bytes32,{STATE_TUPLE},uint8,bytes[],bytes)")

    sid = None
    st_bytes = None
    total_gas = 0; total_cd = 0; max_gas = 0; max_cd = 0

    for i, (kind, mask) in enumerate(plan):
        b_list = [parts["batches"][bi] for bi in range(4) if (mask & (1 << bi))]
        b_enc = encode_bytes_array(b_list)
        if kind == "start":
            hdr_enc = encode_bytes(parts["hdr"])
            hl = 135 * 32
            head = hl.to_bytes(32,"big") + b"".join(x.to_bytes(32,"big") for x in parts["anchors"]) + nonce.to_bytes(32,"big") + mask.to_bytes(32,"big") + (hl + len(hdr_enc)).to_bytes(32,"big")
            cd = start_sel + (head + hdr_enc + b_enc).hex()
            ret = bytes.fromhex(rpc("eth_call", [{"from": SENDER, "to": vaddr, "data": cd}, "latest"])[2:])
            sid = "0x" + ret[:32].hex()
            st_off = int.from_bytes(ret[32:64], "big")
            st_bytes = ret[st_off:]
            r = send_tx(vaddr, cd, f"TX {i+1} start(mask=0x{mask:02x})")
        elif kind == "air":
            hdr_enc = encode_bytes(parts["hdr"])
            # Head: sid(1) + off_st(1) + off_hdr(1) + anchors(131) + mask(1) + off_b(1) = 136 slots
            hl = 136 * 32
            off_st = hl
            off_hdr = off_st + len(st_bytes)
            off_b = off_hdr + len(hdr_enc)
            head = (
                bytes.fromhex(sid[2:])
                + off_st.to_bytes(32,"big")
                + off_hdr.to_bytes(32,"big")
                + b"".join(x.to_bytes(32,"big") for x in parts["anchors"])
                + mask.to_bytes(32,"big")
                + off_b.to_bytes(32,"big")
            )
            cd = air_sel + (head + st_bytes + hdr_enc + b_enc).hex()
            ret = bytes.fromhex(rpc("eth_call", [{"from": SENDER, "to": vaddr, "data": cd}, "latest"])[2:])
            st_off = int.from_bytes(ret[:32], "big")
            st_bytes = ret[st_off:]
            r = send_tx(vaddr, cd, f"TX {i+1} air(mask=0x{mask:02x})")
        elif kind == "continue":
            hl = 4 * 32
            off_st = hl
            off_b = off_st + len(st_bytes)
            head = bytes.fromhex(sid[2:]) + off_st.to_bytes(32,"big") + mask.to_bytes(32,"big") + off_b.to_bytes(32,"big")
            cd = cont_sel + (head + st_bytes + b_enc).hex()
            ret = bytes.fromhex(rpc("eth_call", [{"from": SENDER, "to": vaddr, "data": cd}, "latest"])[2:])
            st_off = int.from_bytes(ret[:32], "big")
            st_bytes = ret[st_off:]
            r = send_tx(vaddr, cd, f"TX {i+1} cont(mask=0x{mask:02x})")
        elif kind == "finalize":
            c_enc = encode_bytes(parts["commit"])
            hl = 5 * 32
            off_st = hl
            off_b = off_st + len(st_bytes)
            off_c = off_b + len(b_enc)
            head = bytes.fromhex(sid[2:]) + off_st.to_bytes(32,"big") + mask.to_bytes(32,"big") + off_b.to_bytes(32,"big") + off_c.to_bytes(32,"big")
            cd = fin_sel + (head + st_bytes + b_enc + c_enc).hex()
            r = send_tx(vaddr, cd, f"TX {i+1} final(mask=0x{mask:02x})")
        if r is None:
            return False
        total_gas += r["gas"]; total_cd += r["calldata"]
        max_gas = max(max_gas, r["gas"]); max_cd = max(max_cd, r["calldata"])

    vp_cd = sig("verifiedProofs(bytes32)") + sid[2:]
    verified = int(rpc("eth_call", [{"from": SENDER, "to": vaddr, "data": vp_cd}, "latest"]), 16) == 1
    print(f"  => ALL PASS! txs={len(plan)}, total_gas={total_gas:,}, total_calldata={total_cd:,} B, max_tx_gas={max_gas:,} ({100*max_gas/16777216:.1f}%), max_tx_cd={max_cd:,} B ({100*max_cd/131072:.1f}%), verifiedProofs={verified}")
    assert verified
    return True


def main():
    anvil = subprocess.Popen(
        ["anvil", "--hardfork", "osaka", "--port", "18545", "--gas-limit", "60000000", "--silent"],
        env=ENV, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(50):
            try: rpc("eth_blockNumber"); break
            except Exception: time.sleep(0.1)

        print("=== DEPLOYMENTS ON ANVIL (OSAKA) ===")
        d0124, _, g0 = deploy_contract("DagBlob0124", "src/DagBlobs.sol")
        d3,    _, g1 = deploy_contract("DagBlob3",    "src/DagBlobs.sol")
        d5,    _, g2 = deploy_contract("DagBlob5",    "src/DagBlobs.sol")
        air,   _, g3 = deploy_contract("AirConstraintVerifier", "src/AirConstraintVerifier.sol", [d0124, d3, d5])
        fri,   _, g4 = deploy_contract("FriVerifier", "src/FriVerifier.sol")
        v_lb8, _, g5 = deploy_contract("FalconChainSessionVerifier", "src/FalconChainSessionVerifier.sol", [PRE_ROOT_LB8, "8", "15", "20", FRI_SEED_LB8, air, fri])
        v_lb5, _, g6 = deploy_contract("FalconChainSessionVerifier", "src/FalconChainSessionVerifier.sol", [PRE_ROOT_LB5, "5", "22", "25", FRI_SEED_LB5, air, fri])
        print(f"TOTAL DEPLOY GAS (5 shared + 1 session verifier): {g0+g1+g2+g3+g4+g5:,}")

        p_lb8 = load_parts("/workspace/fm31/sol/vectors_lb8")
        p_lb5 = load_parts("/workspace/fm31/sol/vectors")

        # Try 4-tx for lb=8 first!
        run_plan("lb=8 4-TX (start+b2 | air+b1 | b3 | final+b0)", v_lb8, p_lb8, [("start", 0x04), ("air", 0x02), ("continue", 0x08), ("finalize", 0x01)], nonce=1)
        run_plan("lb=8 4-TX (start+b0 | air+b1 | b3 | final+b2)", v_lb8, p_lb8, [("start", 0x01), ("air", 0x02), ("continue", 0x08), ("finalize", 0x04)], nonce=2)
        # 5-tx for lb=8
        run_plan("lb=8 5-TX (start+b1 | air | b0+b2 | b3 | final)", v_lb8, p_lb8, [("start", 0x02), ("air", 0x00), ("continue", 0x05), ("continue", 0x08), ("finalize", 0x00)], nonce=3)

        # Try 5-tx and 6-tx for lb=5
        ok5 = run_plan("lb=5 5-TX (start+b1 | air | b0+b2 | b3 | final)", v_lb5, p_lb5, [("start", 0x02), ("air", 0x00), ("continue", 0x05), ("continue", 0x08), ("finalize", 0x00)], nonce=10)
        if not ok5:
            run_plan("lb=5 6-TX (start+b1 | air | b0 | b2 | b3 | final)", v_lb5, p_lb5, [("start", 0x02), ("air", 0x00), ("continue", 0x01), ("continue", 0x04), ("continue", 0x08), ("finalize", 0x00)], nonce=11)
            run_plan("lb=5 7-TX (start | air | b0 | b1 | b2 | b3 | final)", v_lb5, p_lb5, [("start", 0x00), ("air", 0x00), ("continue", 0x01), ("continue", 0x02), ("continue", 0x04), ("continue", 0x08), ("finalize", 0x00)], nonce=12)
    finally:
        os.kill(anvil.pid, signal.SIGTERM)
        anvil.wait(timeout=5)


if __name__ == "__main__":
    main()
