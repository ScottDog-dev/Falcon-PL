#!/usr/bin/env python3
# Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""Shared watcher-eth submit: serialization, confirmation and state handling."""
from __future__ import annotations

import importlib.util
import os
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import pl_watcher_submit as pws  # noqa: E402

OK_OUT = 'submit-base-deposit tx=abc {\n  "type": "ok",\n  "msg": "accepted"\n}'


def load_script(name: str, mod: str):
    spec = importlib.util.spec_from_file_location(mod, HERE / name)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class Proc(types.SimpleNamespace):
    pass


class FakeChain:
    """Watcher sequence that advances only when a submitted tx 'applies'."""

    def __init__(self, seq=15, applies=True):
        self.seq = seq
        self.applies = applies
        self.in_flight = 0
        self.max_in_flight = 0
        self.lock = threading.Lock()

    def run(self, cmd, **kw):
        with self.lock:
            self.in_flight += 1
            self.max_in_flight = max(self.max_in_flight, self.in_flight)
        time.sleep(0.02)
        if self.applies:
            with self.lock:
                self.seq += 1
        with self.lock:
            self.in_flight -= 1
        return Proc(returncode=0, stdout=OK_OUT, stderr="")

    def read(self):
        return self.seq


class CtlAccepted(unittest.TestCase):
    def test_current_ctl_output_is_accepted(self):
        self.assertTrue(pws.ctl_accepted(0, OK_OUT))

    def test_legacy_forms(self):
        self.assertTrue(pws.ctl_accepted(0, 'x {"accepted": true}'))
        self.assertTrue(pws.ctl_accepted(0, 'x {"ok": true}'))

    def test_error_and_nonzero(self):
        self.assertFalse(pws.ctl_accepted(0, 'x {"type": "error", "msg": "bad sequence"}'))
        self.assertFalse(pws.ctl_accepted(1, OK_OUT))


class SubmitConfirmed(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def call(self, chain, wait=0.3):
        return pws.submit_confirmed(
            ["ctl"], ctl="ctl", rpc="x", account="watcher-eth", root=self.root,
            poll=0.01, wait=wait, _run=chain.run, _seq=chain.read,
        )

    def test_applied_when_sequence_advances(self):
        st, _ = self.call(FakeChain())
        self.assertEqual(st, pws.APPLIED)

    def test_accepted_but_evicted_is_unconfirmed_not_done(self):
        # 31 Dec 2026: mempool said accepted, tx never sealed.
        st, out = self.call(FakeChain(applies=False), wait=0.1)
        self.assertEqual(st, pws.UNCONFIRMED)
        self.assertIn("still 15", out)

    def test_already_resolved(self):
        run = lambda cmd, **kw: Proc(returncode=1, stdout="", stderr="base deposit already resolved")
        st, _ = pws.submit_confirmed(["c"], ctl="c", rpc="x", account="w", root=self.root,
                                     wait=0.1, _run=run, _seq=lambda: 1)
        self.assertEqual(st, pws.RESOLVED)

    def test_rejected(self):
        run = lambda cmd, **kw: Proc(returncode=1, stdout="", stderr="connection refused")
        st, _ = pws.submit_confirmed(["c"], ctl="c", rpc="x", account="w", root=self.root,
                                     wait=0.1, _run=run, _seq=lambda: 1)
        self.assertEqual(st, pws.REJECTED)

    def test_two_daemons_are_serialized(self):
        chain = FakeChain()
        res = []
        ths = [threading.Thread(target=lambda: res.append(self.call(chain)[0])) for _ in range(6)]
        for t in ths:
            t.start()
        for t in ths:
            t.join()
        self.assertEqual(chain.max_in_flight, 1)
        self.assertEqual(res, [pws.APPLIED] * 6)
        self.assertEqual(chain.seq, 21)


class BaseWatcherState(unittest.TestCase):
    def setUp(self):
        self.m = load_script("pl-base-auto-mint.py", "base_mint_under_test")
        self.dep = {
            "deposit_id": "a4" * 32, "asset": "USDC", "amount": 5_000_000,
            "dest20_raw": "00" * 20, "dest20": "0x" + "00" * 20, "timestamp": 1_000,
        }
        self.m.resolve_credit_to = lambda *a, **k: "fm52qx42m"
        self.st = {"last_block": 0, "done": {}, "pending": {}, "stuck": {}}

    def run_with(self, status, now=1_100):
        self.m.submit_base_deposit = lambda *a, **k: (status, "out")
        return self.m.process_deposit(self.dep, self.st, {}, now, "http://x")

    def test_applied_marks_done(self):
        self.run_with(pws.APPLIED)
        self.assertIn(self.dep["deposit_id"], self.st["done"])
        self.assertNotIn(self.dep["deposit_id"], self.st["pending"])

    def test_unconfirmed_stays_pending_with_backoff(self):
        self.run_with(pws.UNCONFIRMED)
        self.assertNotIn(self.dep["deposit_id"], self.st["done"])
        p = self.st["pending"][self.dep["deposit_id"]]
        self.assertEqual(p["tries"], 1)
        self.assertGreater(p["next_try"], 1_100)
        # Not retried before next_try.
        called = []
        self.m.submit_base_deposit = lambda *a, **k: called.append(1) or (pws.APPLIED, "")
        self.m.process_deposit(p, self.st, {}, 1_101, "http://x")
        self.assertEqual(called, [])
        self.m.process_deposit(p, self.st, {}, p["next_try"], "http://x")
        self.assertEqual(called, [1])
        self.assertIn(self.dep["deposit_id"], self.st["done"])

    def test_unconfirmed_parks_after_cap(self):
        self.dep["tries"] = self.m.MAX_UNCONFIRMED - 1
        self.run_with(pws.UNCONFIRMED)
        self.assertIn(self.dep["deposit_id"], self.st["stuck"])
        self.assertNotIn(self.dep["deposit_id"], self.st["pending"])
        self.assertNotIn(self.dep["deposit_id"], self.st["done"])

    def test_rejected_keeps_retrying(self):
        self.dep["tries"] = 50
        self.run_with(pws.REJECTED)
        self.assertIn(self.dep["deposit_id"], self.st["pending"])


class EthPqImports(unittest.TestCase):
    def test_eth_pq_uses_shared_submit(self):
        m = load_script("pl-eth-pq-auto-mint.py", "eth_pq_under_test")
        seen = {}

        def fake(cmd, **kw):
            seen.update(kw, cmd=cmd)
            return pws.APPLIED, "ok"

        orig = m.pws.submit_confirmed
        m.pws.submit_confirmed = fake
        try:
            st, _ = m.submit_eth_pq_deposit({
                "asset": "USDC", "deposit_id": "11" * 32, "sender": "0x" + "22" * 20,
                "dest20": "0x" + "33" * 20, "amount": 1, "timestamp": 1, "block": 1, "tx_hash": "0x",
            }, "fm52qx42m")
        finally:
            m.pws.submit_confirmed = orig
        self.assertEqual(st, pws.APPLIED)
        self.assertEqual(seen["account"], m.WATCHER)
        self.assertIn("submit-eth-pq-deposit", seen["cmd"])


if __name__ == "__main__":
    unittest.main()
