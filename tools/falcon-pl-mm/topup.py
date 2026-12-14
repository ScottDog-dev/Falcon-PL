#!/usr/bin/env python3
# Copyright (c) 2025-2026 BEARTEC. All rights reserved. See LICENSE.
"""Wallet-to-wallet top-ups plus low-water and group-shortfall alerts for the Falcon testnet MM bots.

Only plain transfers between MM bot wallets (pay / pay-asset). No minting, faucet, AMM swaps or
bridge actions. Stdlib only. Never prints keys (keys stay inside falcon-pl-ctl's --keys-dir).

Rules (all per wallet, per asset, against the pair's inventory target):
  * a wallet below low_pct of target is topped up to 100% of target;
  * donors are makers above keep_pct of target (they keep keep_pct), then treasury wallets
    above their configured floor. Takers never donate (their own process owns their sequence);
  * per-run and per-London-day caps bound what moves.
Sequence safety: the standalone bots call maybe_run() between ticks in their own loop and
every transfer waits for its commit; treasury sends take a shared file lock.
"""
from __future__ import annotations

import fcntl
import json
import os
import subprocess
import sys
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

LONDON = ZoneInfo("Europe/London")
FEE_FPL = 2
DECIMALS = {"FPL": 0, "ETH": 18, "USDC": 6, "BTC4": 8, "BTC": 8}


def shared_dir() -> str:
    return os.environ.get("TOPUP_SHARED_DIR", "/var/lib/falcon-pl-mm")


def london_day(ts: float | None = None) -> str:
    dt = datetime.now(tz=LONDON) if ts is None else datetime.fromtimestamp(ts, tz=timezone.utc).astimezone(LONDON)
    return dt.date().isoformat()


def fmt(asset: str, raw: int) -> str:
    d = DECIMALS.get(asset, 0)
    if d == 0:
        return f"{raw} {asset}"
    s = f"{raw / 10 ** d:.{min(d, 6)}f}"
    return f"{s} {asset} ({raw} raw)"


# ---------------------------------------------------------------- planner (pure)
def plan_topups(bals, recipients, donors, targets, *, treasuries=(), floors=None, low_pct=80, keep_pct=125,
                fee_reserve_fpl=50, max_run=None, busy=()):
    """bals {wallet: {asset: int}} (FPL included); targets {asset: per-wallet target}.
    Returns (transfers, unmet, capped): transfers = [(src, dest, asset, amount, reason)];
    unmet[asset] = shortfall no donor could cover; capped[asset] = shortfall held back by max_run."""
    have = {w: {a: int(v) for a, v in x.items()} for w, x in bals.items()}
    floors = {a: int(v) for a, v in (floors or {}).items()}
    max_run = {a: int(v) for a, v in (max_run or {}).items()}
    moved: dict[str, int] = {}
    plans, unmet, capped = [], {}, {}
    busy = set(busy)

    def donor_spare(w: str, asset: str) -> int:
        t = int(targets.get(asset, 0))
        keep = -(-t * keep_pct // 100) + (fee_reserve_fpl if asset == "FPL" else 0)
        return have.get(w, {}).get(asset, 0) - keep

    def treasury_spare(w: str, asset: str) -> int:
        return have.get(w, {}).get(asset, 0) - floors.get(asset, 0)

    def fee_ok(w: str) -> bool:
        return have.get(w, {}).get("FPL", 0) >= FEE_FPL + 10

    for asset, tgt in sorted(targets.items()):
        tgt = int(tgt)
        if tgt <= 0:
            continue
        low = tgt * low_pct // 100
        shorts = sorted(
            ((tgt - have.get(w, {}).get(asset, 0), w) for w in recipients
             if w not in busy and w in have and have[w].get(asset, 0) < low),
            reverse=True,
        )
        for need, w in shorts:
            left = need
            cap_left = max_run.get(asset, 1 << 200) - moved.get(asset, 0)
            sources = sorted(((donor_spare(d, asset), d, "maker surplus") for d in donors
                              if d != w and d not in busy and d in have), reverse=True)
            sources += [(treasury_spare(t, asset), t, "treasury above floor") for t in treasuries if t in have and t != w]
            for spare, src, why in sources:
                if left <= 0 or cap_left <= 0:
                    break
                if spare <= 0 or not fee_ok(src):
                    continue
                amt = min(spare, left, cap_left)
                if amt <= 0:
                    continue
                have[src][asset] = have[src].get(asset, 0) - amt
                have[w][asset] = have[w].get(asset, 0) + amt
                moved[asset] = moved.get(asset, 0) + amt
                cap_left -= amt
                left -= amt
                plans.append((src, w, asset, amt, f"{asset} {why}"))
            if left > 0:
                (capped if cap_left <= 0 else unmet)[asset] = (capped if cap_left <= 0 else unmet).get(asset, 0) + left
    return plans, unmet, capped


# ---------------------------------------------------------------- shared state (locked JSON)
@contextmanager
def _flock(path: str, timeout: float = 120.0):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o660)
    end = time.time() + timeout
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.time() > end:
                    raise TimeoutError("lock timeout " + os.path.basename(path))
                time.sleep(0.5)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def treasury_lock(timeout: float = 120.0):
    return _flock(os.path.join(shared_dir(), "treasury.lock"), timeout)


def _shared_path() -> str:
    return os.path.join(shared_dir(), "topup-shared.json")


def shared_update(fn):
    """Read-modify-write the shared JSON ({alerts, treasury_out}) under a lock."""
    with _flock(_shared_path() + ".lock", 30):
        try:
            with open(_shared_path()) as f:
                d = json.load(f)
        except Exception:
            d = {}
        d.setdefault("alerts", {})
        d.setdefault("treasury_out", {})
        out = fn(d)
        tmp = _shared_path() + ".tmp"
        with open(tmp, "w") as f:
            json.dump(d, f, indent=1, sort_keys=True)
        os.replace(tmp, _shared_path())
        return out


def record_treasury_out(asset: str, amount: int, now: float | None = None) -> None:
    day = london_day(now)

    def upd(d):
        a = d["treasury_out"].setdefault(asset, {})
        a[day] = int(a.get(day, 0)) + int(amount)
        for k in sorted(a)[:-30]:
            del a[k]
    shared_update(upd)


def runway_days(asset: str, spare: int, now: float | None = None) -> float | None:
    """Days the treasury can keep paying, from the measured outflow of the last 7 London days
    (averaged over the days since its first recorded outflow). None = no outflow recorded yet."""
    snap = shared_update(lambda d: json.loads(json.dumps(d["treasury_out"].get(asset, {}))))
    if not snap:
        return None
    t = time.time() if now is None else now
    days = sorted(snap)
    last7 = [x for x in days if (datetime.fromisoformat(london_day(t)) - datetime.fromisoformat(x)).days < 7]
    if not last7:
        return None
    span = max(1, min(7, (datetime.fromisoformat(london_day(t)) - datetime.fromisoformat(last7[0])).days + 1))
    avg = sum(int(snap[x]) for x in last7) / span
    return None if avg <= 0 else max(0.0, spare) / avg


# ---------------------------------------------------------------- alerts
def notify(key: str, text: str, throttle_s: float, env_file: str = "", now: float | None = None) -> bool:
    """One alert per key per throttle window (shared across the MM processes). Always logs an ALERT line;
    posts to the existing falcon-mm Discord alert path when a webhook is configured."""
    t = time.time() if now is None else now

    def gate(d):
        last = float(d["alerts"].get(key, 0))
        if t - last < throttle_s:
            return False
        d["alerts"][key] = t
        return True
    try:
        if not shared_update(gate):
            return False
    except Exception:
        return False
    posted = None
    try:
        sys.path.insert(0, os.environ.get("FALCON_MM_DIR", "/opt/falcon-mm"))
        from falcon_mm.alerts import _webhook_url, post_alert  # type: ignore
        posted = "webhook" if _webhook_url(env_file) else "no-webhook-configured"
        post_alert(text, env_file=env_file)
    except Exception as e:  # alerting must never break a bot
        posted = "post-failed:" + type(e).__name__
    print(f"ALERT {key} [{posted}] {text}", flush=True)
    return True


def treasury_check(treasury: str, bal: dict, assets, floors, *, env_file="", low_runway_days=3.0, throttle_s=6 * 3600, now=None) -> list[str]:
    """Low-water alerts for one treasury wallet: at/below floor, or runway under low_runway_days."""
    sent = []
    for a in assets:
        b = int(bal.get(a, 0))
        fl = int((floors or {}).get(a, 0))
        rw = runway_days(a, b - fl, now)
        rws = "no treasury draw recorded yet" if rw is None else f"about {rw:.1f} days at the measured draw"
        if b <= fl:
            txt = f"falcon-mm treasury {treasury} LOW {a}: balance {fmt(a, b)} is at or below its floor {fmt(a, fl)}; top-up transfers of {a} from the treasury are off ({rws})."
        elif rw is not None and rw < low_runway_days:
            txt = f"falcon-mm treasury {treasury} low {a}: {fmt(a, b)} (floor {fmt(a, fl)}); runway {rws}."
        else:
            continue
        if notify(f"tre-low:{treasury}:{a}", txt, throttle_s, env_file, now):
            sent.append(a)
    return sent


def group_check(pair: str, unmet: dict, group_have: dict, group_target: dict, *, env_file="", throttle_s=3 * 3600, now=None) -> list[str]:
    sent = []
    for a, short in sorted(unmet.items()):
        if short <= 0:
            continue
        txt = (f"falcon-mm {pair} group below target: need {fmt(a, short)} more across wallets "
               f"(group holds {fmt(a, group_have.get(a, 0))} vs summed target {fmt(a, group_target.get(a, 0))}; "
               f"no maker surplus or treasury stock above floor left to move).")
        if notify(f"group:{pair}:{a}", txt, throttle_s, env_file, now):
            sent.append(a)
    return sent


# ---------------------------------------------------------------- ctl I/O
def ctl_account(ctl: str, addr: str, wallet: str, timeout: int = 30) -> dict | None:
    try:
        r = subprocess.run([ctl, "--addr", addr, "account", "--account", wallet], capture_output=True, text=True, timeout=timeout)
        j = json.loads(r.stdout)
        b = j.get("body", j)
        out = {"FPL": int(b["balance"]), "seq": int(b["sequence"])}
        for k, v in (b.get("assets") or {}).items():
            out[k] = int(v)
        return out
    except Exception:
        return None


def send(ctl, addr, scheme, keys_dir, network_id, src, dest, asset, amt, *, wait_s=90, dry=False):
    """One transfer; waits for the donor's sequence to move. Returns (ok, short_output, committed)."""
    args = (["pay", "--from", src, "--to", dest, "--amount", str(amt)] if asset == "FPL" else
            ["pay-asset", "--from", src, "--to", dest, "--asset", asset, "--amount", str(amt)])
    if dry:
        return True, "dry-run", False
    s0 = (ctl_account(ctl, addr, src) or {}).get("seq")
    cmd = [ctl, "--addr", addr, *args, "--scheme", scheme, "--keys-dir", keys_dir, "--network-id", str(network_id)]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    out = " ".join((r.stdout + " " + r.stderr).split())[-220:].replace(keys_dir, "<keys>")
    ok = "accepted" in out
    committed = False
    if ok and s0 is not None:
        end = time.time() + wait_s
        while time.time() < end:
            time.sleep(2)
            cur = ctl_account(ctl, addr, src)
            if cur and cur["seq"] > s0:
                committed = True
                break
    return ok, out, committed


# ---------------------------------------------------------------- standalone bots (mm.py loop)
def _ints(cfg: dict, prefix: str, base: str) -> dict:
    out = {}
    for asset, suffix in ((base, "BASE"), ("FPL", "FPL")):
        v = cfg.get(f"{prefix}_{suffix}", "")
        if str(v).strip():
            out[asset] = int(v)
    return out


def build_plan(cfg: dict, state: dict, busy=(), now: float | None = None):
    """Read balances through ctl and plan. Returns a dict with transfers/unmet/capped/bals/... or None if reads failed."""
    ctl, addr = cfg["CTL"], cfg["RPC_ADDR"]
    base = cfg["TOPUP_BASE_ASSET"].strip()
    makers = [w.strip() for w in cfg["WALLETS"].split(",") if w.strip()]
    takers = [w.strip() for w in cfg.get("TOPUP_TAKERS", "").split(",") if w.strip()]
    tre = [w.strip() for w in cfg.get("TOPUP_TREASURY", "").split(",") if w.strip()]
    targets = _ints(cfg, "TOPUP_TARGET", base)
    floors = _ints(cfg, "TOPUP_FLOOR", base)
    bals = {}
    for w in makers + takers + tre:
        b = ctl_account(ctl, addr, w)
        if b is None:
            if w in tre:
                continue
            return None  # never plan on a partial view of the pair
        bals[w] = b
    day = london_day(now)
    t = state.setdefault("topup", {})
    if t.get("day") != day:
        t["day"], t["moved"] = day, {}
    daily = _ints(cfg, "TOPUP_DAILY", base)
    per_run = _ints(cfg, "TOPUP_MAX_RUN", base)
    max_run = {a: max(0, min(per_run.get(a, 1 << 200), daily.get(a, 1 << 200) - int(t["moved"].get(a, 0)))) for a in targets}
    transfers, unmet, capped = plan_topups(
        bals, makers + takers, makers, targets, treasuries=[w for w in tre if w in bals], floors=floors,
        low_pct=int(cfg.get("TOPUP_LOW_PCT", "80")), keep_pct=int(cfg.get("TOPUP_KEEP_PCT", "125")),
        fee_reserve_fpl=int(cfg.get("FEE_RESERVE_FPL", "50")), max_run=max_run, busy=busy)
    return {"base": base, "makers": makers, "takers": takers, "treasuries": tre, "targets": targets, "floors": floors,
            "bals": bals, "transfers": transfers, "unmet": unmet, "capped": capped}


def maybe_run(cfg: dict, state: dict, busy=(), *, force: bool = False, dry: bool | None = None, now: float | None = None):
    """Called by mm.py between ticks. No-op unless TOPUP_ENABLED=1; at most every TOPUP_EVERY_S."""
    if cfg.get("TOPUP_ENABLED", "0") != "1":
        return None
    t = time.time() if now is None else now
    ts = state.setdefault("topup", {})
    if not force and t - float(ts.get("last", 0)) < float(cfg.get("TOPUP_EVERY_S", "300")):
        return None
    ts["last"] = t
    dry = (cfg.get("DRY_RUN", "1") != "0" or cfg.get("TOPUP_DRY", "0") == "1") if dry is None else dry
    plan = build_plan(cfg, state, busy, t)
    if plan is None:
        print("topup: balances unavailable, skipped", flush=True)
        return None
    pair, base = cfg.get("PAIR", base_pair(cfg)), plan["base"]
    env_file = cfg.get("DISCORD_ENV_FILE", "/etc/falcon-mm/discord.env")
    kd = cfg.get("TOPUP_KEYS_DIR", cfg.get("KEYS_DIR", ""))
    done = []
    for src, dest, asset, amt, why in plan["transfers"]:
        lock = treasury_lock() if src in plan["treasuries"] else _null()
        with lock:
            ok, out, committed = send(cfg["CTL"], cfg["RPC_ADDR"], cfg.get("SCHEME", "falcon"), kd, cfg.get("NETWORK_ID", "2300"),
                                      src, dest, asset, amt, wait_s=int(cfg.get("TOPUP_COMMIT_WAIT_S", "90")), dry=dry)
        print(f"TOPUP {'DRY ' if dry else ''}{src} -> {dest} {asset} {amt} ({why}) ok={ok} committed={committed} {out}", flush=True)
        if not ok:
            break
        if not dry:
            ts["moved"][asset] = int(ts["moved"].get(asset, 0)) + amt
            if src in plan["treasuries"]:
                record_treasury_out(asset, amt, t)
        done.append((src, dest, asset, amt))
    if not plan["transfers"]:
        print("topup: nothing below its low threshold" if not (plan["unmet"] or plan["capped"]) else "topup: shortfall but nothing movable", flush=True)
    if plan["capped"]:
        print(f"topup: held back by run/daily cap: {plan['capped']}", flush=True)
    # alerts
    for w in plan["treasuries"]:
        if w in plan["bals"]:
            treasury_check(w, plan["bals"][w], [base, "FPL"], plan["floors"], env_file=env_file,
                           low_runway_days=float(cfg.get("TOPUP_LOW_RUNWAY_DAYS", "3")), now=t)
    wallets = plan["makers"] + plan["takers"]
    group_check(pair, plan["unmet"], {a: sum(plan["bals"][w].get(a, 0) for w in wallets) for a in plan["targets"]},
                {a: tg * len(wallets) for a, tg in plan["targets"].items()}, env_file=env_file, now=t)
    return {"plan": plan, "done": done}


def base_pair(cfg: dict) -> str:
    return cfg.get("PAIR", "?")


@contextmanager
def _null():
    yield


if __name__ == "__main__":
    # python3 topup.py plan ENVFILE   -> read-only: show what a top-up would move right now
    if len(sys.argv) >= 3 and sys.argv[1] == "plan":
        c = {}
        for line in open(sys.argv[2]):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                c[k.strip()] = v.strip()
        p = build_plan(c, {}, ())
        if p is None:
            print("balances unavailable")
            raise SystemExit(1)
        for w, b in p["bals"].items():
            print("BAL", w, json.dumps({k: v for k, v in b.items() if k != "seq"}))
        print("targets", p["targets"], "floors", p["floors"])
        for s, d, a, n, why in p["transfers"]:
            print("WOULD MOVE", s, "->", d, fmt(a, n), f"[{why}]")
        if not p["transfers"]:
            print("WOULD MOVE nothing")
        print("unmet", p["unmet"], "capped", p["capped"])
    else:
        print("usage: topup.py plan ENVFILE", file=sys.stderr)
        raise SystemExit(2)
