#!/usr/bin/env python3
# Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""Serialized, confirmed Falcon submits for watcher accounts shared by several daemons.

The Base deposit watcher (pl-base-auto-mint.py) and the Ethereum PQ deposit
watcher (pl-eth-pq-auto-mint.py) both have to sign as the consensus watcher
account (watcher-eth). falcon-pl-ctl picks "next committed sequence" for each
submit, and the node replaces a pending mempool tx that has the same
(account, sequence). Two daemons submitting at the same time therefore evict
each other's txs while both see {"type": "ok", "msg": "accepted"}.

This module:
- takes an exclusive flock shared by every watcher daemon on the host, so only
  one watcher tx is in flight at a time;
- treats mempool acceptance as "submitted", not "done": the submit counts as
  applied only once the watcher account's committed sequence moves past the
  value read before the submit (while the lock is still held);
- understands the current ctl output ("type": "ok") as well as the older
  "accepted": true / "ok": true forms.
"""
from __future__ import annotations

import fcntl
import json
import os
import subprocess
import time
from pathlib import Path

APPLIED = "applied"          # committed sequence advanced: the tx is on chain
RESOLVED = "resolved"        # node said the deposit id is already resolved
UNCONFIRMED = "unconfirmed"  # accepted into the mempool but not seen on chain in time
REJECTED = "rejected"        # ctl / node refused the submit


def lock_path(root: Path) -> Path:
    return Path(os.environ.get("FPL_WATCHER_SUBMIT_LOCK", str(root / "run/watcher-submit.lock")))


def confirm_secs() -> float:
    return float(os.environ.get("FPL_SUBMIT_CONFIRM_SECS", "60"))


def _json_after_brace(out: str) -> dict | None:
    i = out.find("{")
    if i < 0:
        return None
    try:
        obj, _ = json.JSONDecoder().raw_decode(out[i:])
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None


def ctl_accepted(returncode: int, out: str) -> bool:
    """True when falcon-pl-ctl reports the node accepted the submit."""
    if returncode != 0:
        return False
    obj = _json_after_brace(out)
    if obj is not None:
        if str(obj.get("type", "")).lower() == "ok":
            return True
        return obj.get("accepted") is True or obj.get("ok") is True
    low = out.replace(" ", "").lower()
    return '"accepted":true' in low or '"ok":true' in low or '"type":"ok"' in low


def account_sequence(ctl, rpc: str, account: str) -> int | None:
    """Committed sequence of one account via 'falcon-pl-ctl account' (read-only)."""
    try:
        p = subprocess.run(
            [str(ctl), "--addr", rpc, "account", "--account", account],
            capture_output=True, text=True, timeout=20,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if p.returncode != 0:
        return None
    obj = _json_after_brace(p.stdout)
    if obj is None:
        return None
    body = obj.get("body") if isinstance(obj.get("body"), dict) else obj
    seq = body.get("sequence")
    return seq if isinstance(seq, int) else None


def submit_confirmed(
    cmd: list,
    *,
    ctl,
    rpc: str,
    account: str,
    root: Path,
    timeout: float = 30,
    poll: float = 2.0,
    wait: float | None = None,
    _run=subprocess.run,
    _seq=None,
    _sleep=time.sleep,
    _now=time.monotonic,
) -> tuple[str, str]:
    """Run one ctl submit for 'account' under the shared lock and confirm it.

    Returns (status, ctl output). status is APPLIED, RESOLVED, UNCONFIRMED or REJECTED.
    """
    seq_of = _seq or (lambda: account_sequence(ctl, rpc, account))
    wait = confirm_secs() if wait is None else wait
    lp = lock_path(root)
    lp.parent.mkdir(parents=True, exist_ok=True)
    with open(lp, "a+") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        try:
            before = seq_of()
            p = _run(cmd, capture_output=True, text=True, timeout=timeout)
            out = ((p.stdout or "") + "\n" + (p.stderr or "")).strip()
            if "already resolved" in out.lower():
                return RESOLVED, out
            if not ctl_accepted(p.returncode, out):
                return REJECTED, out
            if before is None:
                return UNCONFIRMED, out + "\n(could not read watcher sequence before submit)"
            deadline = _now() + wait
            while _now() < deadline:
                _sleep(poll)
                now_seq = seq_of()
                if now_seq is not None and now_seq > before:
                    return APPLIED, out
            return UNCONFIRMED, out + "\n(watcher sequence still %d after %.0fs)" % (before, wait)
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)
