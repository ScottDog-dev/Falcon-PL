# Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
"""#node-alerts posts. The webhook URL is never logged or included in exceptions."""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request


DISCORD_LIMIT = 1900
ALERT_UA = "falcon-mm"


def _webhook_url(env_file: str = "") -> str:
    u = os.environ.get("FPL_DISCORD_WEBHOOK_URL") or os.environ.get("DISCORD_HEALTH_WEBHOOK_URL") or ""
    path = env_file or os.environ.get("FPL_DISCORD_ENV_FILE") or ""
    if not u and path and os.path.isfile(path):
        with open(path) as fh:
            for line in fh:
                k, _, v = line.strip().partition("=")
                key = k.strip().removeprefix("export ")
                if key in ("FPL_DISCORD_WEBHOOK_URL", "DISCORD_HEALTH_WEBHOOK_URL") and v:
                    u = v.strip().strip('"').strip("'")
                    break
    return u


def post_alert(text: str, *, env_file: str = "", sleep=time.sleep) -> bool:
    """POST content to the health webhook. Returns True if delivered or no webhook is set."""
    u = _webhook_url(env_file)
    if not u:
        return True
    body = json.dumps({"content": text[:DISCORD_LIMIT]}).encode()
    req = urllib.request.Request(
        u,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json", "User-Agent": ALERT_UA},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            resp.read()
        return True
    except urllib.error.HTTPError as e:
        if e.code == 429:
            try:
                ra = float((e.headers or {}).get("Retry-After") or 1)
            except (TypeError, ValueError):
                ra = 1.0
            sleep(min(max(ra, 0.1), 60))
            try:
                with urllib.request.urlopen(req, timeout=10) as resp:
                    resp.read()
                return True
            except Exception:
                return False
        return False
    except Exception:
        return False


class AlertGate:
    """Debounce alerts by key."""

    def __init__(self, min_interval_s: int = 900):
        self.min_interval_s = min_interval_s
        self._last: dict[str, float] = {}
        self._day: dict[str, str] = {}
        self._cond: dict[str, dict] = {}
        self.last_recovered_after_s = 0.0

    def allow(self, key: str, now: float | None = None) -> bool:
        t = time.time() if now is None else now
        prev = self._last.get(key, 0)
        if t - prev < self.min_interval_s:
            return False
        self._last[key] = t
        return True

    def allow_daily(self, key: str, day: str) -> bool:
        """True only the first time for this key on this day (day is a London date string)."""
        if self._day.get(key) == day:
            return False
        self._day[key] = day
        return True

    def observe(self, key: str, bad: bool, now: float | None = None, *, confirm: int = 1, repeat_s: float = 6 * 3600) -> str | None:
        """Condition alerting with dedupe. Returns "fire", "remind", "recover" or None.

        A condition must be bad for `confirm` consecutive observations before it fires. While it
        stays bad it is silent, apart from one reminder every `repeat_s`. When it clears after having
        fired, "recover" is returned once. State persists, so a restart does not re-fire.
        """
        t = time.time() if now is None else now
        c = self._cond.setdefault(key, {"bad": 0, "active": False, "since": 0.0, "last": 0.0})
        if bad:
            c["bad"] = int(c.get("bad", 0)) + 1
            if not c.get("active"):
                if c["bad"] >= max(1, int(confirm)):
                    c.update(active=True, since=t, last=t)
                    return "fire"
                return None
            if repeat_s > 0 and t - float(c.get("last", 0)) >= repeat_s:
                c["last"] = t
                return "remind"
            return None
        was = bool(c.get("active"))
        since = float(c.get("since", 0))
        c.update(bad=0, active=False)
        self.last_recovered_after_s = (t - since) if was else 0.0
        return "recover" if was else None

    def to_dict(self) -> dict:
        return {"last": self._last, "day": self._day, "cond": self._cond}

    @classmethod
    def from_dict(cls, raw: dict | None, min_interval_s: int = 900) -> "AlertGate":
        g = cls(min_interval_s)
        if raw and isinstance(raw.get("last"), dict):
            g._last = {str(k): float(v) for k, v in raw["last"].items()}
        if raw and isinstance(raw.get("day"), dict):
            g._day = {str(k): str(v) for k, v in raw["day"].items()}
        if raw and isinstance(raw.get("cond"), dict):
            g._cond = {str(k): dict(v) for k, v in raw["cond"].items() if isinstance(v, dict)}
        return g
