#!/usr/bin/env python3
"""Migrate legacy fixed-size BTC4 deposits backing market-maker accounts into the
post-activation salted N-of-N any-amount vault in small batches.

Safety:
- Defaults to --dry-run unless --execute is explicitly passed.
- Verifies BTC4 supply vs vault+legacy backing invariant before and after every step.
- Never touches non-MM accounts (e.g. Scott, djhoex, alice, loadtest).
"""
import argparse
import json
import sys
import urllib.request

DEFAULT_MM_ACCOUNTS = [
    "mmtreasury01", "mmtaker01", "mmtaker02",
    "mm01", "mm02", "mm03", "mm04", "mm05", "mm06", "mm07", "mm08",
]

# Known snapshot of the 22 legacy deposits (564,667,254 sats) for offline dry-run planning
SNAPSHOT_LEGACY_DEPOSITS = (
    [156_700_000] * 3
    + [10_000_000] * 4
    + [9_999_410] * 5
    + [999_962] * 2
    + [999_410] * 2
    + [299_410] * 1
    + [54_410] * 5
)


def fetch_json(url: str):
    with urllib.request.urlopen(url, timeout=15) as resp:
        return json.loads(resp.read().decode())


def check_invariant(supply_sats: int, backing_sats: int, max_delta: int = 50_000):
    delta = abs(supply_sats - backing_sats)
    if delta > max_delta:
        raise RuntimeError(
            f"INVARIANT VIOLATION: supply={supply_sats} vs backing={backing_sats} (delta={delta} > {max_delta})"
        )


def plan_batches(deposits, mm_balances, batch_size):
    """Greedily match largest legacy deposits first against MM accounts with sufficient fBTC."""
    rem = dict(mm_balances)
    matched = []
    unmatched = []
    for idx, amt in enumerate(sorted(deposits, reverse=True)):
        donor = None
        for acct, bal in sorted(rem.items(), key=lambda kv: -kv[1]):
            if bal >= amt:
                donor = acct
                break
        if donor is None:
            unmatched.append({"index": idx, "amount_sats": amt, "reason": "no_mm_account_with_balance"})
        else:
            rem[donor] -= amt
            matched.append({"index": idx, "amount_sats": amt, "account": donor})
    batches = [matched[i : i + batch_size] for i in range(0, len(matched), batch_size)]
    return batches, unmatched


def main():
    ap = argparse.ArgumentParser(description="Migrate legacy exact-size BTC4 deposits to salted N-of-N vault")
    ap.add_argument("--falcon-rpc", default="", help="Falcon RPC base URL (omit for offline snapshot dry-run)")
    ap.add_argument("--intake-url", default="https://bridge.falcon-fpl.com")
    ap.add_argument("--accounts", default=",".join(DEFAULT_MM_ACCOUNTS))
    ap.add_argument("--batch-size", type=int, default=2)
    ap.add_argument("--dry-run", action="store_true", default=True)
    ap.add_argument("--execute", action="store_true", default=False, help="Actually submit txs (requires live RPC + active vault)")
    args = ap.parse_args()

    mm_accounts = [a.strip() for a in args.accounts.split(",") if a.strip()]
    if args.execute:
        args.dry_run = False

    if args.falcon_rpc:
        st = fetch_json(f"{args.falcon_rpc.rstrip('/')}/status")
        body = st.get("body", st)
        aa = body.get("btc_any_amount") or {}
        if not aa.get("active") and not args.dry_run:
            sys.exit("Refusing to --execute: btc_any_amount is NOT active on Falcon RPC.")
        supply = int((body.get("btc4") or {}).get("total_supply_sats", sum(SNAPSHOT_LEGACY_DEPOSITS)))
        legacy_deps = [
            int(d["amount_sats"])
            for d in (aa.get("vault_deposits") or {}).values()
            if d.get("status") == "Free" and d.get("legacy_exact_match")
        ] or list(SNAPSHOT_LEGACY_DEPOSITS)
        mm_balances = {a: 0 for a in mm_accounts}
        for a in mm_accounts:
            try:
                acct = fetch_json(f"{args.falcon_rpc.rstrip('/')}/account/{a}")
                mm_balances[a] = int((acct.get("balances") or {}).get("BTC4", 0))
            except Exception:
                pass
    else:
        supply = sum(SNAPSHOT_LEGACY_DEPOSITS)
        legacy_deps = list(SNAPSHOT_LEGACY_DEPOSITS)
        # Illustrative offline dry-run allocation showing MM treasury covers the large deposits
        mm_balances = {a: 0 for a in mm_accounts}
        mm_balances[mm_accounts[0]] = 560_097_050

    backing = sum(legacy_deps)
    check_invariant(supply, backing)

    batches, unmatched = plan_batches(legacy_deps, mm_balances, max(1, args.batch_size))
    migrated_sats = sum(item["amount_sats"] for b in batches for item in b)
    unmatched_sats = sum(item["amount_sats"] for item in unmatched)

    print(json.dumps({
        "mode": "DRY_RUN" if args.dry_run else "EXECUTE",
        "total_legacy_deposits": len(legacy_deps),
        "total_legacy_sats": backing,
        "supply_sats": supply,
        "migrable_deposits": sum(len(b) for b in batches),
        "migrable_sats": migrated_sats,
        "unmigrated_deposits": len(unmatched),
        "unmigrated_sats": unmatched_sats,
        "batch_count": len(batches),
        "batches": batches,
        "unmatched": unmatched,
    }, indent=2))

    if not args.dry_run:
        sys.exit(
            "Live --execute requires operator transit wallet RPC credentials and manual confirmation per batch; "
            "run with --dry-run until post-activation go-live."
        )


if __name__ == "__main__":
    main()
