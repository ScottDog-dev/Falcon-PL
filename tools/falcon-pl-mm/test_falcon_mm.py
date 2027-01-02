#!/usr/bin/env python3
# Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
from decimal import Decimal
import json
import os
import tempfile
import time
import unittest

from falcon_mm.caps import DailyCaps, london_day
from falcon_mm.config import load_config, pair_to_mm_env, public_summary
from falcon_mm.inventory import WalletBal, gaps_for_pair, below_target
from falcon_mm.rebalance import plan_amm_swaps, plan_wallet_transfers
from falcon_mm.alerts import AlertGate
from falcon_mm.service import Engine
from unittest import mock


def write_cfg(tmp, **overrides):
    raw = {
        "mode": "shadow",
        "state_dir": tmp,
        "health_file": os.path.join(tmp, "health.json"),
        "state_file": os.path.join(tmp, "state.json"),
        "amm_max_pool_frac": "0.02",
        "rebalance_enabled": True,
        "tick_s": 1,
        "pairs": {
            "ETH-FPL": {
                "base_asset": "ETH",
                "base_decimals": 18,
                "maker_wallets": ["mmeth01", "mmeth02"],
                "taker_wallets": ["mmtakereth01"],
                "inventory_targets": {"ETH": str(10 ** 18), "FPL": "1000"},
                "daily_cap_base": str(10 ** 19),
                "daily_cap_fpl": "100000",
                "band_lo": "48000",
                "band_hi": "52000",
                "levels": "1",
                "quote_min_fpl": "500",
                "quote_max_fpl": "500",
                "spacing_bps": "25",
            }
        },
    }
    raw.update(overrides)
    path = os.path.join(tmp, "config.json")
    with open(path, "w") as f:
        json.dump(raw, f)
    return path


class FakeIO:
    def __init__(self, env, accounts=None, book=None, pools=None, height=1000):
        self.cfg = env
        self.accounts = accounts or {}
        self.book = book or {"bids": [{"price": 49000}], "asks": [{"price": 51000}]}
        self._pools = pools or []
        self._height = height
        self.ctl_calls = []
        self.dry_calls = []

    def account(self, w):
        row = self.accounts[w]
        return row[0], row[1], row[2]

    def open_orders(self, w):
        return []

    def orderbook(self, pair):
        return self.book

    def height(self):
        return self._height

    def pools(self):
        return self._pools

    def now(self):
        return 0

    def sleep(self, s):
        return

    def ctl_tx(self, *args):
        if self.cfg.get("DRY_RUN", "1") != "0":
            self.dry_calls.append(args)
            return "accepted (dry)"
        self.ctl_calls.append(args)
        return 'tx_id=abc {"type":"ok","msg":"accepted"}'


class TestConfig(unittest.TestCase):
    def test_load_and_public_summary_omits_secrets(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_cfg(tmp, cloud_api_key_file="/etc/falcon-mm/cloud-api-key")
            cfg = load_config(path)
            self.assertEqual(cfg.mode, "shadow")
            self.assertTrue(cfg.dry_writes)
            self.assertEqual(cfg.pairs["ETH-FPL"].base_asset, "ETH")
            summ = public_summary(cfg)
            blob = json.dumps(summ)
            self.assertNotIn("cloud_api_key", blob)
            self.assertNotIn("/etc/falcon-mm/cloud-api-key", blob)
            env = pair_to_mm_env(cfg, cfg.pairs["ETH-FPL"])
            self.assertEqual(env["DRY_RUN"], "1")


class TestRebalance(unittest.TestCase):
    def test_moves_between_our_wallets_first_without_going_below_target(self):
        bals = {
            "mmeth01": WalletBal("mmeth01", fpl=5000, assets={"ETH": 3 * 10 ** 18}),
            "mmeth02": WalletBal("mmeth02", fpl=5000, assets={"ETH": 0}),
        }
        targets = {"ETH": 10 ** 18, "FPL": 1000}
        gaps = gaps_for_pair(bals, ["mmeth01", "mmeth02"], targets)
        self.assertEqual(len(below_target(gaps)), 1)
        xfers = plan_wallet_transfers(bals, gaps)
        self.assertEqual(len(xfers), 1)
        xf = xfers[0]
        self.assertEqual(xf.src, "mmeth01")
        self.assertEqual(xf.dest, "mmeth02")
        self.assertEqual(xf.asset, "ETH")
        self.assertEqual(xf.amount, 10 ** 18)
        # donor stays at or above target
        self.assertGreaterEqual(bals["mmeth01"].get("ETH") - xf.amount, targets["ETH"])

    def test_amm_swap_capped_at_two_percent_of_pool(self):
        bals = {
            "mmeth01": WalletBal("mmeth01", fpl=100_000, assets={"ETH": 0}),
        }
        # overall short ETH, long FPL. Pool has 50 ETH (50e18).
        pools = [{"id": "eth-fpl", "asset_a": "FPL", "asset_b": "ETH", "reserve_a": "5000000", "reserve_b": str(50 * 10 ** 18)}]
        # one wallet, target 1 ETH and 0 FPL so FPL is long, ETH short
        swaps = plan_amm_swaps(bals, {"ETH": 10 ** 18, "FPL": 0}, pools, max_frac=Decimal("0.02"))
        self.assertEqual(len(swaps), 1)
        sw = swaps[0]
        self.assertEqual(sw.token_in, "FPL")
        self.assertEqual(sw.token_out, "ETH")
        # 2% of 5_000_000 FPL reserve
        self.assertEqual(sw.max_in, 100_000)
        self.assertEqual(sw.amount_in, 100_000)

    def test_cross_asset_plans_first_leg_through_fpl(self):
        bals = {
            "mmeth01": WalletBal("mmeth01", fpl=10, assets={"ETH": 5 * 10 ** 18}),
        }
        pools = [
            {"id": "eth-fpl", "asset_a": "ETH", "asset_b": "FPL", "reserve_a": str(50 * 10 ** 18), "reserve_b": "5000000"},
            {"id": "usdc-fpl", "asset_a": "USDC", "asset_b": "FPL", "reserve_a": "1000000000000", "reserve_b": "5000000"},
        ]
        # short USDC (target high), long ETH
        swaps = plan_amm_swaps(
            bals,
            {"ETH": 10 ** 18, "USDC": 10 ** 12, "FPL": 0},
            pools,
            max_frac=Decimal("0.02"),
        )
        self.assertTrue(swaps)
        self.assertEqual(swaps[0].token_in, "ETH")
        self.assertEqual(swaps[0].token_out, "FPL")
        self.assertLessEqual(swaps[0].amount_in, int(0.02 * 50 * 10 ** 18))


class TestCaps(unittest.TestCase):
    def test_daily_cap_and_london_day(self):
        caps = DailyCaps()
        self.assertTrue(caps.allow("ETH-FPL", cap_base=100, cap_fpl=0, add_base=50, now=0))
        caps.record("ETH-FPL", add_base=50, now=0)
        self.assertFalse(caps.allow("ETH-FPL", cap_base=100, cap_fpl=0, add_base=60, now=0))
        self.assertTrue(london_day(0))  # 1970-01-01 in London

    def test_pause_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            pause = os.path.join(tmp, "ETH.pause")
            path = write_cfg(tmp)
            cfg = load_config(path)
            p = cfg.pairs["ETH-FPL"]
            p.pause_file = pause
            self.assertFalse(p.is_paused())
            open(pause, "w").close()
            self.assertTrue(p.is_paused())


class TestShadowEngine(unittest.TestCase):
    def test_shadow_logs_but_does_not_forward_writes_to_ctl(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_cfg(tmp)
            cfg = load_config(path)
            accounts = {
                "mmeth01": (5000, 3 * 10 ** 18, 7),
                "mmeth02": (5000, 0, 3),
                "mmtakereth01": (8000, 10 ** 18, 2),
            }
            pools = [{
                "id": "eth-fpl",
                "asset_a": "ETH",
                "asset_b": "FPL",
                "reserve_a": str(50 * 10 ** 18),
                "reserve_b": "5000000",
            }]
            ios = []

            def factory(env):
                io = FakeIO(env, accounts=accounts, pools=pools)
                ios.append(io)
                return io

            eng = Engine(cfg, io_factory=factory)
            report = eng.tick({})
            eth = report["pairs"]["ETH-FPL"]
            self.assertFalse(eth["paused"])
            self.assertTrue(eth["transfers"])
            self.assertEqual(eth["transfers"][0]["src"], "mmeth01")
            self.assertEqual(eth["transfers"][0]["dest"], "mmeth02")
            # shadow path must not invoke FakeIO.ctl_tx
            self.assertEqual(sum(len(io.ctl_calls) for io in ios), 0)
            self.assertEqual(eth["transfers"][0]["result"], "accepted (shadow)")

    def test_one_sided_taker_still_sells_into_bids(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_cfg(tmp)
            cfg = load_config(path)
            accounts = {
                "mmeth01": (50, 10 ** 18, 1),
                "mmeth02": (50, 10 ** 18, 1),
                "mmtakereth01": (50, 10 ** 18, 1),
            }
            book = {"bids": [{"price": 49500}], "asks": []}

            def factory(env):
                return FakeIO(env, accounts=accounts, book=book)

            eng = Engine(cfg, io_factory=factory)
            # disable rebalance so the tick is just book making / taking
            cfg.rebalance_enabled = False
            report = eng.tick({})
            taker = report["pairs"]["ETH-FPL"]["taker"]
            self.assertIsNotNone(taker)
            self.assertEqual(taker.get("side"), "sell")
            self.assertTrue(taker.get("ok"))


class TestCancelAllEngine(unittest.TestCase):
    def test_cancel_all_file_cancels_orders_and_places_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_cfg(tmp, mode="live")
            cfg = load_config(path)
            kill = os.path.join(tmp, "cancel-all")
            cfg.cancel_all_file = kill
            accounts = {
                "mmeth01": (5000, 3 * 10 ** 18, 7),
                "mmeth02": (5000, 0, 3),
                "mmtakereth01": (8000, 10 ** 18, 2),
            }
            orders = {"mmeth01": [{"id": 4, "pair": "ETH-FPL"}, {"id": 2, "pair": "ETH-FPL"}], "mmeth02": [], "mmtakereth01": []}
            ios = []

            class OrdersIO(FakeIO):
                def open_orders(self, w):
                    return list(orders.get(w, []))

            def factory(env):
                io = OrdersIO(env, accounts=accounts)
                ios.append(io)
                return io

            eng = Engine(cfg, io_factory=factory)
            # Without the file: normal tick (no cancel_all key).
            self.assertNotIn("cancel_all", eng.tick({})["pairs"]["ETH-FPL"])
            open(kill, "w").close()
            ios.clear()
            state = {}
            eth = eng.tick(state)["pairs"]["ETH-FPL"]
            self.assertTrue(eth["paused"])
            self.assertEqual(eth["cancel_all"]["remaining"], 2)
            calls = [c for io in ios for c in io.ctl_calls]
            self.assertEqual(calls, [("cancel-order", "--who", "mmeth01", "--order-id", "2")])
            self.assertEqual(eth["placed"], [])
            self.assertEqual(eth["transfers"], [])


class TestAlertDedupe(unittest.TestCase):
    def test_gate_once_per_day_and_condition_lifecycle(self):
        g = AlertGate()
        self.assertTrue(g.allow_daily("cap:X", "2026-12-14"))
        self.assertFalse(g.allow_daily("cap:X", "2026-12-14"))
        self.assertTrue(g.allow_daily("cap:X", "2026-12-15"))
        evs = [g.observe("book", True, t, confirm=3, repeat_s=1000) for t in (0, 10, 20, 30, 500, 1100)]
        self.assertEqual(evs, [None, None, "fire", None, None, "remind"])
        self.assertEqual(g.observe("book", False, 1200), "recover")
        self.assertIsNone(g.observe("book", False, 1300))
        g2 = AlertGate.from_dict(g.to_dict())
        self.assertIsNone(g2.observe("book", True, 2000, confirm=3))  # a flap needs to persist again

    def test_state_survives_restart_without_refiring(self):
        g = AlertGate()
        for t in range(3):
            g.observe("book", True, t, confirm=3)
        g2 = AlertGate.from_dict(g.to_dict())
        self.assertIsNone(g2.observe("book", True, 10, confirm=3, repeat_s=1000))


class TestAlertEngine(unittest.TestCase):
    def _engine(self, tmp, accounts, book, **pair_over):
        path = write_cfg(tmp, mode="live", topup={"low_pct": 80, "keep_pct": 125, "fee_reserve_fpl": 5})
        cfg = load_config(path)
        cfg.book_alert_confirm_ticks = 3
        cfg.inv_alert_confirm_ticks = 1
        for k, v in pair_over.items():
            setattr(cfg.pairs["ETH-FPL"], k, v)
        cfg.rebalance_enabled = False
        return cfg, Engine(cfg, io_factory=lambda env: FakeIO(env, accounts=accounts, book=book))

    def test_daily_cap_message_once_per_day(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch("falcon_mm.service.post_alert", return_value=True) as pa:
            accounts = {"mmeth01": (50000, 3 * 10 ** 18, 1), "mmeth02": (50000, 3 * 10 ** 18, 1), "mmtakereth01": (50000, 10 ** 18, 1)}
            cfg, eng = self._engine(tmp, accounts, {"bids": [{"price": 49500}], "asks": [{"price": 50500}]},
                                    daily_cap_base=1, daily_cap_fpl=1)
            for _ in range(6):
                eng.tick({})
            texts = [c.args[0] for c in pa.call_args_list if "daily cap" in c.args[0]]
            self.assertEqual(len(texts), 1)
            self.assertIn("once per day", texts[0])

    def test_wallet_to_wallet_topup_does_not_use_daily_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            accounts = {"mmeth01": (50000, 4 * 10 ** 18, 1), "mmeth02": (50000, 0, 1), "mmtakereth01": (50000, 10 ** 18, 1)}
            cfg, eng = self._engine(tmp, accounts, {"bids": [{"price": 49500}], "asks": [{"price": 50500}]},
                                    daily_cap_base=1, daily_cap_fpl=1)
            cfg.rebalance_enabled = True
            cfg.mode = "shadow"
            eth = eng.tick({})["pairs"]["ETH-FPL"]
            self.assertTrue(eth["transfers"])
            self.assertEqual(eng.caps.used.get("ETH-FPL", {}).get("base", 0), 0)

    def test_empty_book_alert_needs_persistence_is_deduped_and_recovers(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch("falcon_mm.service.post_alert", return_value=True) as pa:
            accounts = {"mmeth01": (50000, 3 * 10 ** 18, 1), "mmeth02": (50000, 3 * 10 ** 18, 1), "mmtakereth01": (50000, 10 ** 18, 1)}
            book = {"bids": [], "asks": []}
            cfg, eng = self._engine(tmp, accounts, book)
            eng.io_factory = lambda env: FakeIO(env, accounts=accounts, book=book)
            pair = cfg.pairs["ETH-FPL"]
            for _ in range(2):
                eng._book_condition(pair, 0, 0)
            self.assertEqual(pa.call_count, 0)  # a flicker is not an alert
            for _ in range(10):
                eng._book_condition(pair, 0, 0)
            self.assertEqual([("EMPTY book" in c.args[0]) for c in pa.call_args_list], [True])
            eng._book_condition(pair, 2, 2)
            self.assertEqual(pa.call_count, 2)
            self.assertIn("recovered", pa.call_args_list[-1].args[0])
            eng._book_condition(pair, 2, 2)
            self.assertEqual(pa.call_count, 2)

    def test_inventory_alert_only_below_refill_threshold(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch("falcon_mm.service.post_alert", return_value=True) as pa:
            tgt = 10 ** 18
            accounts = {"mmeth01": (50000, 3 * tgt, 1), "mmeth02": (50000, 3 * tgt, 1), "mmtakereth01": (50000, int(tgt * 0.93), 1)}
            cfg, eng = self._engine(tmp, accounts, {"bids": [{"price": 49500}], "asks": [{"price": 50500}]})
            eng.tick({})
            self.assertFalse([c for c in pa.call_args_list if "inventory" in c.args[0]])
            accounts["mmtakereth01"] = (50000, int(tgt * 0.5), 1)
            for _ in range(4):
                eng.tick({})
            inv = [c.args[0] for c in pa.call_args_list if "inventory" in c.args[0]]
            self.assertEqual(len(inv), 1)
            self.assertIn("80% refill threshold", inv[0])
            accounts["mmtakereth01"] = (50000, tgt, 1)
            eng.tick({})
            self.assertTrue([c for c in pa.call_args_list if "inventory recovered" in c.args[0]])


class TestTakerExpiry(unittest.TestCase):
    def test_taker_expiry_falls_back_to_expiry_blocks(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = load_config(write_cfg(tmp))
            p = cfg.pairs["ETH-FPL"]
            p.expiry_blocks = "60"
            self.assertEqual(p.taker_expiry(), 60)
            p.taker_expiry_blocks = "20"
            self.assertEqual(p.taker_expiry(), 20)


if __name__ == "__main__":
    unittest.main()
