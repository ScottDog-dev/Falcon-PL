#!/usr/bin/env python3
"""Operator script tests: Falcon direct attestation saves Bitcoin witness data,
and the separate Bitcoin proof script produces only Bitcoin proof files.
Run: python3 -m unittest discover -s tools/fpl-operator/tests -p 'test_*.py'
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
NOTE = "withdraw/../../note"
TXID = "ab" * 32
BINDING = "cd" * 32


def public_input():
    h = bytearray(hashlib.sha256(b"FPL3" + bytes.fromhex(TXID) + bytes.fromhex(BINDING)).digest())
    h[0] &= 0x1F
    return h.hex()


STUB = r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
d = Path(os.environ["STUB_DIR"])
name = Path(sys.argv[0]).name
a = sys.argv[1:]
with open(d / "calls", "a") as f:
    f.write(json.dumps([name] + a) + "\n")
def opt(k):
    return a[a.index(k) + 1]
fail = os.environ.get("STUB_FAIL", "")
data = json.loads((d / "data.json").read_text())
if fail == name or (a and fail == name + ":" + a[0]):
    sys.exit("stub failure: " + fail)
if name == "ctl":
    if a[2] == "status":
        print(json.dumps({"body": {}}))
    elif a[2] == "btc-pq-claim":
        print("{}")
    elif a[2] == "operator":
        (d / "submitted.json").write_text(opt("--body"))
    else:
        sys.exit("unexpected ctl")
elif name == "bitcoin":
    print(json.dumps({"blockhash": "bb", "height": 1, "tx": [data["txid"]], "hex": "00"}))
elif name == "attest":
    if a[0] == "mode":
        out = {"proof_system": "sha256-direct-v1"}
    elif a[0] == "direct":
        out = {"kind": "bitvm2_attest_v2", "attest": {"proof_system": "sha256-direct-v1"}}
    elif a[0] == "bitcoin-input":
        out = data["input"]
    else:
        sys.exit("unexpected attest command")
    Path(opt("--out")).write_text(json.dumps(out))
elif name == "setup":
    if a[0] == "v3-wtns":
        Path(opt("--out")).write_text("witness")
        Path(opt("--binding-out")).write_text(data["binding"])
    elif a[0] == "vk-import":
        Path(opt("--out-bin")).write_bytes(b"v3-vk")
    elif a[0] == "proof-import":
        Path(opt("--out-bin")).write_bytes(b"v3-proof")
        Path(opt("--public-bin")).write_bytes(b"v3-public")
        print(json.dumps({"verifies": fail != "verify", "public_be": ["00" * 32 if fail == "public" else data["public"]]}))
    else:
        sys.exit("unexpected setup command")
elif name == "snark":
    assert a[:3] == ["groth16", "prove", "v3-zkey"], a
    Path(a[4]).write_text("{}")
    Path(a[5]).write_text("[]")
'''


class BitcoinProofScripts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = Path(self.tmp.name)
        for n in ["ctl", "bitcoin", "attest", "setup", "snark"]:
            p = self.d / n
            p.write_text(STUB)
            p.chmod(0o755)
        self.input = {
            "purpose": "bitcoin-dispute-v3", "note_id": NOTE,
            "pegout_txid_display": TXID, "binding_commit_hex": BINDING,
        }
        (self.d / "data.json").write_text(json.dumps({
            "txid": TXID, "binding": BINDING, "input": self.input, "public": public_input(),
        }))
        self.deploy = self.d / "deployment"
        self.deploy.mkdir()
        (self.deploy / "vk.bin").write_bytes(b"v3-vk")
        self.env = {
            "PATH": os.environ["PATH"], "STUB_DIR": str(self.d),
            "FPL_ATTEST": str(self.d / "attest"), "FPL_SETUP": str(self.d / "setup"),
            "SNARKJS": str(self.d / "snark"), "FPL_OP_FALCON_CTL": str(self.d / "ctl"),
            "FPL_OP_FALCON_RPC": "local", "FPL_OP_FALCON_ACCOUNT": "op1",
            "FPL_OP_BITCOIN_CLI": str(self.d / "bitcoin"), "FPL_OP_BITCOIN_ARGS": "",
            "FPL_ATTEST_NOTE": NOTE, "FPL_ATTEST_PEGOUT_TXID": TXID,
            "FPL_ATTEST_CLAIM_TXID": "cc" * 32,
            "FPL_V3_ZKEY": "v3-zkey", "FPL_V3_VK_JSON": "v3-vk.json",
            "FPL_OP_PROOF_DIR": str(self.deploy),
            "FPL_BITCOIN_INPUT_DIR": str(self.d / "saved"),
        }

    def tearDown(self):
        self.tmp.cleanup()

    def attest(self, **kw):
        return subprocess.run(["bash", str(SCRIPTS / "fpl-operator-attest.sh")],
                              env={**self.env, **kw}, capture_output=True, text=True)

    def prove(self, *extra, **kw):
        return subprocess.run(["bash", str(SCRIPTS / "fpl-operator-bitcoin-proof.sh"),
                               "--note-id", NOTE, "--pegout-txid", TXID,
                               "--out", str(self.d / "out"), *extra],
                              env={**self.env, **kw}, capture_output=True, text=True)

    def calls(self):
        p = self.d / "calls"
        return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []

    def test_direct_attestation_saves_separate_bitcoin_input(self):
        r = self.attest()
        self.assertEqual(r.returncode, 0, r.stderr)
        saved = list((self.d / "saved").iterdir())
        self.assertEqual([p.name for p in saved], [hashlib.sha256(NOTE.encode()).hexdigest() + ".json"])
        self.assertEqual(json.loads(saved[0].read_text()), self.input)
        submitted = json.loads((self.d / "submitted.json").read_text())
        self.assertEqual(submitted["attest"]["proof_system"], "sha256-direct-v1")
        self.assertFalse(any(c[0] in ("setup", "snark") for c in self.calls()))

        # The saved witness remains usable without querying the ledger again.
        r = self.prove("--saved-input", str(saved[0]), FPL_OP_FALCON_CTL="")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.d / "out" / "proof.bin").read_bytes(), b"v3-proof")
        self.assertEqual(json.loads((self.d / "out" / "bitcoin-input.json").read_text()), self.input)

    def test_failed_save_does_not_submit_falcon_attestation(self):
        r = self.attest(STUB_FAIL="attest:bitcoin-input")
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse((self.d / "submitted.json").exists())
        self.assertFalse(any(c[0] in ("setup", "snark") for c in self.calls()))

    def test_current_ledger_proof_is_separate_and_never_overwrites(self):
        r = self.prove()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(sorted(p.name for p in (self.d / "out").iterdir()),
                         ["binding_commit.hex", "bitcoin-input.json", "proof.bin", "public.bin", "vk.bin"])
        self.assertEqual([p.name for p in self.deploy.iterdir()], ["vk.bin"])
        self.assertFalse((self.d / "submitted.json").exists())
        self.assertNotEqual(self.prove().returncode, 0)

    def test_invalid_proofs_keys_and_saved_inputs_write_nothing(self):
        for failure in ["verify", "public", "snark"]:
            with self.subTest(failure=failure):
                r = self.prove(STUB_FAIL=failure)
                self.assertNotEqual(r.returncode, 0)
                self.assertFalse((self.d / "out").exists())
        (self.deploy / "vk.bin").write_bytes(b"different-vk")
        r = self.prove()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("deployment key", r.stderr)
        self.assertFalse((self.d / "out").exists())
        wrong = self.d / "wrong.json"
        wrong.write_text(json.dumps({**self.input, "note_id": "another"}))
        r = self.prove("--saved-input", str(wrong))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("different withdrawal", r.stderr)
        self.assertFalse((self.d / "out").exists())


if __name__ == "__main__":
    unittest.main()
