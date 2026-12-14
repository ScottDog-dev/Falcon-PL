#!/usr/bin/env python3
# Copyright (c) 2025-2026 BEARTEC. All rights reserved. See LICENSE.
import os
import tempfile
import time
import unittest

os.environ["TOPUP_SHARED_DIR"] = tempfile.mkdtemp(prefix="topup-test-")
import topup  # noqa: E402
from topup import plan_topups  # noqa: E402

E = 10 ** 18
T = {"ETH": E * 6 // 10, "FPL": 50_000}


def bal(eth, fpl):
    return {"ETH": eth, "FPL": fpl}


class PlanTests(unittest.TestCase):
    def setUp(self):
        self.bals = {
            "mk1": bal(1_200 * E // 1000, 100_000), "mk2": bal(1_200 * E // 1000, 100_000),
            "tk": bal(70 * E // 1000, 60_000), "tre": bal(5 * E, 1_000),
        }

    def plan(self, **kw):
        a = dict(treasuries=["tre"], floors={"ETH": E // 2, "FPL": 500}, low_pct=80, keep_pct=125, max_run={})
        a.update(kw)
        return plan_topups(self.bals, ["mk1", "mk2", "tk"], ["mk1", "mk2"], T, **a)

    def test_makers_first_then_treasury_and_donors_keep_headroom(self):
        xs, unmet, capped = self.plan()
        self.assertEqual(unmet, {})
        self.assertEqual(sum(x[3] for x in xs if x[1] == "tk"), T["ETH"] - 70 * E // 1000)
        self.assertTrue(all(x[0] in ("mk1", "mk2") for x in xs), "makers cover it before the treasury is used")
        keep = -(-T["ETH"] * 125 // 100)
        for m in ("mk1", "mk2"):
            self.assertGreaterEqual(self.bals[m]["ETH"] - sum(x[3] for x in xs if x[0] == m), keep)

    def test_no_move_above_low_threshold(self):
        self.bals["tk"]["ETH"] = T["ETH"] * 81 // 100
        self.assertEqual(self.plan()[0], [])
        self.bals["tk"]["ETH"] = T["ETH"] * 79 // 100
        self.assertEqual(len(self.plan()[0]), 1)

    def test_takers_never_donate(self):
        self.bals["tk"] = bal(9 * E, 90_000)
        self.bals["mk1"]["ETH"] = 0
        xs, _, _ = self.plan(treasuries=[])
        self.assertTrue(all(x[0] != "tk" for x in xs))

    def test_treasury_floor_cannot_be_drained(self):
        for m in ("mk1", "mk2"):
            self.bals[m]["ETH"] = 0
        self.bals["tre"]["ETH"] = E // 2 + E // 10  # only 0.1 above the floor
        xs, unmet, _ = self.plan()
        self.assertEqual(sum(x[3] for x in xs if x[0] == "tre"), E // 10)
        self.assertGreater(unmet["ETH"], 0, "the rest is reported as a group shortfall")
        self.assertGreaterEqual(self.bals["tre"]["ETH"] - E // 10, E // 2)

    def test_zero_treasury_stock_means_unmet_not_error(self):
        for m in ("mk1", "mk2"):
            self.bals[m]["ETH"] = 0
        self.bals["tre"]["ETH"] = 0
        xs, unmet, _ = self.plan()
        self.assertEqual(xs, [])
        self.assertEqual(unmet["ETH"], T["ETH"] * 3 - 70 * E // 1000)

    def test_per_run_cap_reports_capped_not_unmet(self):
        xs, unmet, capped = self.plan(max_run={"ETH": E // 20})
        self.assertEqual(sum(x[3] for x in xs if x[2] == "ETH"), E // 20)
        self.assertEqual(unmet.get("ETH", 0), 0)
        self.assertGreater(capped["ETH"], 0)

    def test_busy_wallets_skipped_and_fee_floor(self):
        xs, _, _ = self.plan(busy={"mk1"})
        self.assertTrue(all(x[0] != "mk1" for x in xs))
        self.bals["mk2"]["FPL"] = 5
        self.bals["mk1"]["ETH"] = 0
        xs, _, _ = self.plan(busy=set(), treasuries=[])
        self.assertTrue(all(x[0] != "mk2" for x in xs), "a donor that can't pay the 2 FPL fee is skipped")

    def test_fpl_transfers_leave_fee_reserve(self):
        self.bals["tk"] = bal(T["ETH"], 100)
        self.bals["mk1"]["FPL"] = 62_500 + 50 + 1_000
        self.bals["mk2"]["FPL"] = 0
        xs, _, _ = self.plan(treasuries=[])
        fpl = [x for x in xs if x[2] == "FPL"]
        self.assertEqual(sum(x[3] for x in fpl), 1_000)


class SharedStateTests(unittest.TestCase):
    def test_alert_throttle_and_runway(self):
        t0 = 1_800_000_000
        self.assertTrue(topup.notify("k1", "hello", 3600, now=t0))
        self.assertFalse(topup.notify("k1", "hello", 3600, now=t0 + 10))
        self.assertTrue(topup.notify("k1", "hello", 3600, now=t0 + 3601))
        self.assertIsNone(topup.runway_days("X", 100, now=t0), "no outflow recorded yet")
        topup.record_treasury_out("X", 300, now=t0)
        topup.record_treasury_out("X", 100, now=t0)
        self.assertAlmostEqual(topup.runway_days("X", 1_000, now=t0), 2.5)

    def test_treasury_check_alerts_at_floor_and_on_short_runway(self):
        t0 = 1_800_100_000
        sent = topup.treasury_check("t1", {"ETH": 0, "FPL": 900}, ["ETH", "FPL"], {"ETH": E // 2, "FPL": 500}, now=t0)
        self.assertEqual(sent, ["ETH"])
        self.assertEqual(topup.treasury_check("t1", {"ETH": 0, "FPL": 900}, ["ETH", "FPL"], {"ETH": E // 2, "FPL": 500}, now=t0 + 5), [])
        topup.record_treasury_out("FPL", 200, now=t0)
        self.assertEqual(topup.treasury_check("t1", {"FPL": 900}, ["FPL"], {"FPL": 500}, low_runway_days=3, now=t0 + 7 * 3600), ["FPL"])

    def test_group_check_is_throttled(self):
        t0 = 1_800_200_000
        self.assertEqual(topup.group_check("P", {"ETH": E}, {"ETH": E}, {"ETH": 3 * E}, now=t0), ["ETH"])
        self.assertEqual(topup.group_check("P", {"ETH": E}, {"ETH": E}, {"ETH": 3 * E}, now=t0 + 60), [])
        self.assertEqual(topup.group_check("P", {}, {}, {}, now=t0 + 99999), [])


class FalconMmWiringTests(unittest.TestCase):
    def test_legacy_wrapper_and_treasury_ex(self):
        from falcon_mm.inventory import WalletBal, gaps_for_pair
        from falcon_mm.rebalance import plan_wallet_transfers, plan_wallet_transfers_ex
        bals = {"a": WalletBal("a", 100_000, {"ETH": 0}), "b": WalletBal("b", 100_000, {"ETH": 2 * E}),
                "tre": WalletBal("tre", 1_000, {"ETH": E})}
        gaps = gaps_for_pair(bals, ["a", "b"], {"ETH": E, "FPL": 1_000})
        legacy = plan_wallet_transfers(bals, gaps)
        self.assertEqual([(x.src, x.dest, x.amount) for x in legacy], [("b", "a", E)])
        xs, unmet, _ = plan_wallet_transfers_ex(bals, gaps, treasuries=["tre"], floors={"ETH": E // 2, "FPL": 500}, low_pct=80, keep_pct=125, donors=["b"])
        self.assertEqual([(x.src, x.dest, x.amount) for x in xs], [("b", "a", E * 3 // 4), ("tre", "a", E // 4)])
        bals["b"] = WalletBal("b", 100_000, {"ETH": E})
        xs, unmet, _ = plan_wallet_transfers_ex(bals, gaps, treasuries=["tre"], floors={"ETH": E // 2, "FPL": 500}, low_pct=80, keep_pct=125, donors=["b"])
        self.assertEqual(sum(x.amount for x in xs if x.src == "tre"), E // 2)
        self.assertEqual(unmet.get("ETH"), E // 2, "short by exactly what treasury floor + keep level hold back")


if __name__ == "__main__":
    unittest.main()
