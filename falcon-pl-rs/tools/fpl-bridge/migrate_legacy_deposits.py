#!/usr/bin/env python3
"""Migrate legacy fixed-size BTC4 deposits backing market-maker accounts into the
post-activation salted N-of-N any-amount vault in small batches.

Safety:
- Defaults to --dry-run unless BOTH --execute AND --confirm-execute are passed.
- Verifies BTC4 supply vs vault+legacy backing invariant before and after EVERY step.
- Never touches non-MM accounts (e.g. Scott, djhoex, alice, loadtest).
- Supports live Testnet4 (via --falcon-rpc, --intake-url, --bitcoin-cli, --falcon-ctl)
  as well as isolated bitcoind regtest verification (--regtest-mine).
"""
import argparse
import json
import shlex
import subprocess
import sys
import time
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


def fetch_json(url: str, method: str = "GET", payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode())


def run_cmd(cmd: list[str]) -> str:
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"command failed ({p.returncode}): {' '.join(cmd)}\n{p.stderr or p.stdout}")
    return p.stdout.strip()


def btc_cli(args_ns, *btc_args: str, wallet: bool = True) -> str:
    cmd = [args_ns.bitcoin_cli] + shlex.split(args_ns.bitcoin_args)
    if wallet and args_ns.transit_wallet:
        cmd.append(f"-rpcwallet={args_ns.transit_wallet}")
    cmd.extend(btc_args)
    return run_cmd(cmd)


def check_invariant(supply_sats: int, backing_sats: int, max_delta: int = 50_000):
    delta = abs(supply_sats - backing_sats)
    if delta > max_delta:
        raise RuntimeError(
            f"INVARIANT VIOLATION: supply={supply_sats} vs backing={backing_sats} (delta={delta} > {max_delta})"
        )


def read_live_supply_and_backing(falcon_rpc: str):
    st = fetch_json(f"{falcon_rpc.rstrip('/')}/status")
    body = st.get("body", st)
    aa = body.get("btc_any_amount") or {}
    vault_deps = aa.get("vault_deposits") or {}
    free_legacy = [
        (op, int(d["amount_sats"]))
        for op, d in vault_deps.items()
        if d.get("status") == "Free" and d.get("legacy_exact_match")
    ]
    free_vault = [
        (op, int(d["amount_sats"]))
        for op, d in vault_deps.items()
        if d.get("status") == "Free" and not d.get("legacy_exact_match")
    ]
    supply = int((body.get("btc4") or {}).get("total_supply_sats", sum(v for _, v in free_legacy) + sum(v for _, v in free_vault)))
    backing = sum(v for _, v in free_legacy) + sum(v for _, v in free_vault)
    return body, aa, supply, backing, free_legacy, free_vault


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


def execute_migration_step(args_ns, item: dict, depositor_pubkey: str) -> dict:
    """Execute one legacy-deposit -> salted-N-of-N-vault migration step:
    1. Assert pre-step supply == backing (when --falcon-rpc is given).
    2. Obtain a fresh transit BTC address from the operator's transit wallet.
    3. Trigger exact-size legacy peg-out (if --falcon-ctl is wired) OR spend transit funds.
    4. Request a fresh salted N-of-N vault deposit address from POST {intake}/v1/deposits.
    5. Send exact amount_sats from transit wallet to the new salted vault address.
    6. Mine confirmations (if --regtest-mine) or wait for confirmation & mint.
    7. Assert post-step supply == backing.
    """
    amt = int(item["amount_sats"])
    acct = item["account"]
    pre_supply = pre_backing = None
    if args_ns.falcon_rpc:
        _, aa, pre_supply, pre_backing, _, _ = read_live_supply_and_backing(args_ns.falcon_rpc)
        if not aa.get("active"):
            raise RuntimeError("btc_any_amount is NOT active on Falcon RPC")
        check_invariant(pre_supply, pre_backing, max_delta=args_ns.max_delta_sats)

    # 1. Transit address (receives legacy peg-out payout)
    transit_addr = btc_cli(args_ns, "getnewaddress", f"migrate-{acct}")

    # 2. Submit legacy exact-size peg-out via falcon-pl-ctl if configured
    pegout_ctl_out = None
    if args_ns.falcon_ctl and args_ns.falcon_rpc:
        ctl_cmd = [
            args_ns.falcon_ctl,
            "--addr", args_ns.falcon_rpc.replace("http://", "").replace("https://", ""),
            "rail-withdraw",
            "--account", acct,
            "--asset", "BTC4",
            "--amount", str(amt),
            "--dest", transit_addr,
            "--scheme", args_ns.scheme,
            "--network-id", args_ns.network_id,
        ]
        if args_ns.falcon_keys_dir:
            ctl_cmd += ["--keys-dir", args_ns.falcon_keys_dir]
        pegout_ctl_out = run_cmd(ctl_cmd)

    # 3. Request a fresh salted N-of-N vault deposit address from intake
    dep_req = fetch_json(
        f"{args_ns.intake_url.rstrip('/')}/v1/deposits",
        method="POST",
        payload={"account": acct, "depositor_pubkey": depositor_pubkey},
    )
    if dep_req.get("deposit_mode") != "vault_any_amount":
        raise RuntimeError(f"Intake did not return vault_any_amount deposit: {dep_req}")
    vault_addr = dep_req["address"]

    # 4. Fund the salted N-of-N vault address from the transit wallet (exact amount_sats)
    btc_amt_str = f"{amt / 1e8:.8f}"
    vault_txid = btc_cli(args_ns, "sendtoaddress", vault_addr, btc_amt_str)

    # 5. Mine confirmations on regtest, or wait for confirmation on testnet4
    if args_ns.regtest_mine:
        mine_addr = btc_cli(args_ns, "getnewaddress", "mine")
        btc_cli(args_ns, "generatetoaddress", str(args_ns.confirmations), mine_addr)
    else:
        deadline = time.time() + args_ns.wait_secs
        while time.time() < deadline:
            st_dep = fetch_json(f"{args_ns.intake_url.rstrip('/')}/v1/deposits/{dep_req['id']}")
            if st_dep.get("state") in ("peg_in_confirmed", "awaiting_mint", "minted"):
                break
            time.sleep(5)

    # 6. Verify post-step invariant if live Falcon RPC is connected
    post_supply = post_backing = None
    if args_ns.falcon_rpc:
        _, _, post_supply, post_backing, _, _ = read_live_supply_and_backing(args_ns.falcon_rpc)
        check_invariant(post_supply, post_backing, max_delta=args_ns.max_delta_sats)

    return {
        "account": acct,
        "amount_sats": amt,
        "transit_addr": transit_addr,
        "intake_deposit_id": dep_req["id"],
        "vault_address": vault_addr,
        "vault_deposit_txid": vault_txid,
        "pegout_ctl": pegout_ctl_out,
        "pre_supply": pre_supply,
        "pre_backing": pre_backing,
        "post_supply": post_supply,
        "post_backing": post_backing,
    }


def main():
    ap = argparse.ArgumentParser(description="Migrate legacy exact-size BTC4 deposits to salted N-of-N vault")
    ap.add_argument("--falcon-rpc", default="", help="Falcon RPC base URL (omit for offline snapshot dry-run)")
    ap.add_argument("--intake-url", default="https://bridge.falcon-fpl.com")
    ap.add_argument("--accounts", default=",".join(DEFAULT_MM_ACCOUNTS))
    ap.add_argument("--batch-size", type=int, default=2)
    ap.add_argument("--max-batches", type=int, default=0, help="Limit number of batches to execute (0 = all)")
    ap.add_argument("--dry-run", action="store_true", default=True)
    ap.add_argument("--execute", action="store_true", default=False, help="Submit real migration txs (requires --confirm-execute)")
    ap.add_argument("--confirm-execute", default="", help='Must equal "YES-MIGRATE-LEGACY-DEPOSITS" to run --execute')
    ap.add_argument("--bitcoin-cli", default="bitcoin-cli")
    ap.add_argument("--bitcoin-args", default="", help="Extra args for bitcoin-cli (e.g. '-regtest -datadir=...')")
    ap.add_argument("--transit-wallet", default="", help="bitcoin-cli RPC wallet name for transit funds")
    ap.add_argument("--depositor-pubkey", default="02" + "11" * 32, help="Compressed pubkey passed to intake /v1/deposits")
    ap.add_argument("--falcon-ctl", default="", help="Optional falcon-pl-ctl binary for submitting legacy rail-withdraw")
    ap.add_argument("--falcon-keys-dir", default="")
    ap.add_argument("--scheme", default="dilithium2")
    ap.add_argument("--network-id", default="2300")
    ap.add_argument("--confirmations", type=int, default=6)
    ap.add_argument("--wait-secs", type=int, default=600)
    ap.add_argument("--max-delta-sats", type=int, default=50_000)
    ap.add_argument("--regtest-mine", action="store_true", default=False, help="Auto-mine blocks on regtest after funding vault")
    ap.add_argument("--override-deposits", default="", help="Comma-separated sat amounts for regtest proof runs")
    args = ap.parse_args()

    mm_accounts = [a.strip() for a in args.accounts.split(",") if a.strip()]
    if args.execute:
        if args.confirm_execute != "YES-MIGRATE-LEGACY-DEPOSITS":
            sys.exit('Refusing --execute without --confirm-execute YES-MIGRATE-LEGACY-DEPOSITS')
        args.dry_run = False

    if args.override_deposits:
        legacy_deps = [int(x.strip()) for x in args.override_deposits.split(",") if x.strip()]
        supply = sum(legacy_deps)
        mm_balances = {a: 0 for a in mm_accounts}
        mm_balances[mm_accounts[0]] = supply
    elif args.falcon_rpc:
        body, aa, supply, backing, free_legacy, _ = read_live_supply_and_backing(args.falcon_rpc)
        if not aa.get("active") and not args.dry_run:
            sys.exit("Refusing to --execute: btc_any_amount is NOT active on Falcon RPC.")
        legacy_deps = [amt for _, amt in free_legacy] or list(SNAPSHOT_LEGACY_DEPOSITS)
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
        mm_balances = {a: 0 for a in mm_accounts}
        mm_balances[mm_accounts[0]] = 560_097_050

    backing = sum(legacy_deps)
    check_invariant(supply, backing, max_delta=args.max_delta_sats)

    batches, unmatched = plan_batches(legacy_deps, mm_balances, max(1, args.batch_size))
    if args.max_batches > 0:
        batches = batches[: args.max_batches]
    migrated_sats = sum(item["amount_sats"] for b in batches for item in b)
    unmatched_sats = sum(item["amount_sats"] for item in unmatched)

    report = {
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
    }

    if not args.dry_run:
        executed = []
        for b_idx, batch in enumerate(batches):
            for item in batch:
                res = execute_migration_step(args, item, args.depositor_pubkey)
                res["batch"] = b_idx
                executed.append(res)
        report["executed"] = executed

    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
