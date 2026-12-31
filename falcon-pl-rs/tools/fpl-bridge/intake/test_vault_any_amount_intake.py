import json, os, tempfile, unittest
from unittest import mock

_TD = tempfile.mkdtemp(prefix="fpl_intake_vault_test_")
os.environ.setdefault("FPL_OP_HOME", _TD)

import fpl_bridge_intake as intake


class TestVaultAnyAmountIntake(unittest.TestCase):
    def test_btc_any_amount_info_inactive_and_active(self):
        self.assertEqual(intake.btc_any_amount_info({"body": {}}), (False, []))
        st = {
            "body": {
                "btc_any_amount": {"active": True},
                "bridge_operators": {
                    "operators": {
                        "op2": {"status": "Active", "btc_xonly_hex": "bb" * 32},
                        "op1": {"status": "Active", "btc_xonly_hex": "aa" * 32},
                        "op3": {"status": "Jailed", "btc_xonly_hex": "cc" * 32},
                    }
                },
            }
        }
        active, keys = intake.btc_any_amount_info(st)
        self.assertTrue(active)
        self.assertEqual(keys, ["aa" * 32, "bb" * 32])

    def test_vault_deposit_skips_ceremony_and_records_salt(self):
        with tempfile.TemporaryDirectory() as td:
            old_graphs = intake.GRAPHS
            intake.GRAPHS = td
            try:
                r = {
                    "id": "abcdef0123456789",
                    "account": "alice",
                    "depositor_pubkey": "02" + "11" * 32,
                    "deposit_mode": "vault_any_amount",
                    "address": "tb1pexample",
                    "script_pubkey_hex": "5120" + "22" * 32,
                    "salt_hex": "33" * 32,
                    "state": "awaiting_funding",
                    "created": int(intake.time.time()),
                }
                utxo = {"txid": "44" * 32, "vout": 0, "value": 73500, "status": {"confirmed": True}}
                with mock.patch.object(intake, "esplora", return_value=[utxo]), \
                     mock.patch.object(intake, "reserved_fundings", return_value=set()), \
                     mock.patch.object(intake, "utxo_confirmed", return_value=True), \
                     mock.patch.object(intake, "outpoint_unspent", return_value=True):
                    changed = intake.step(r)
                self.assertTrue(changed)
                self.assertEqual(r["state"], "peg_in_confirmed")
                self.assertEqual(r["funding_sats"], 73500)
                self.assertEqual(r["vault_deposit_bind_body"]["kind"], "operator_vault_deposit_bind")
                self.assertEqual(r["vault_deposit_bind_body"]["salt_hex"], "33" * 32)
                salts = json.load(open(os.path.join(td, "vault-salts.json")))
                self.assertEqual(salts[f"{'44'*32}:0"], "33" * 32)
                self.assertEqual(os.stat(os.path.join(td, "vault-salts.json")).st_mode & 0o777, 0o600)
            finally:
                intake.GRAPHS = old_graphs


if __name__ == "__main__":
    unittest.main()
