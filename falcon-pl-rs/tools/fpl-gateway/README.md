# fpl-gateway: Falcon Cloud RPC gateway

BEARTEC Build Plan step 3. A keyed, rate-limited, metered HTTPS JSON-RPC front for a
Falcon PL node. **Falcon PL is a testnet.** FPL testnet tokens have no monetary
value; the paid tiers buy RPC capacity and support, not tokens.

```
client --HTTPS--> Caddy :443 --> fpl-gatewayd 127.0.0.1:8545 --wire JSON--> node 127.0.0.1:19312
                                   metrics 127.0.0.1:9187
```

## Hosting plan
Runs on the **Helsinki public seed host (5.78.142.246)**, next to the seed node.
Source of truth: `crates/fd-pl/scripts/network-2300.env` (Public door: Helsinki 8 GB relay,
v12 listens locally) and `scripts/pl-seat-relay.py` (v12 :19312 is that host's own node).
The gateway talks only to that local node over loopback; it never dials seats over
Tailscale and never touches the relay. Install steps: `deploy/INSTALL.md` (not yet run).

## Tiers (prices approved; limits are PROPOSALS for Scott)

| Tier | Price | Sustained | Burst | Monthly quota (units) | `fpl_submitTx` |
|---|---|---|---|---|---|
| Free | £0 | 5 req/s | 10 | 300,000 | 10 / min |
| Builder | £29 / month | 25 req/s | 50 | 5,000,000 | 120 / min |
| Scale | £199 / month | 100 req/s | 200 | 50,000,000 | 600 / min |

One read = 1 unit; `fpl_submitTx` = 5 units. Quotas reset on the 1st of each month,
00:00 UTC. Request body cap 64 KiB. All values live in `gateway.toml`.

## API
`POST /v1/rpc`, JSON-RPC 2.0, key in `Authorization: Bearer fplk_...` or `X-API-Key`.

| Method | Node message | Params |
|---|---|---|
| `fpl_status` | `status_req` then slimmed (tip, version, rails only; never the account or AMM dump) | none |
| `fpl_health` | `health_req` | `warnings` (max 64) |
| `fpl_getAccount` | `account_query` | `account` |
| `fpl_orderBook` | `order_book_query` | `pair`, `levels` (max 200) |
| `fpl_openOrders` | `open_orders_query` | `account` |
| `fpl_fills` | fills-store when `[market_data]` is on, else the node ring | `pair?`, `account?`, `from?`, `to?`, `cursor?`, `limit` (max 500 on the store, 200 on the node) |
| `fpl_pairs` | fills-store | none |
| `fpl_ticker` | fills-store 24h stats (observer time) | `pair?` |
| `fpl_candles` | fills-store (observer time, not verified UTC) | `pair`, `interval` (`1m`/`5m`/`15m`/`1h`/`4h`/`1d`), `from?`, `to?`, `limit` (max 500) |
| `fpl_submitTx` | `submit_tx` | `tx` (signed tx object) |

Nothing else is reachable: no admin (`WireMsg::is_admin`), mesh, snapshot or ctl
messages. Params can't set `type`. Errors: -32001 auth, -32005 rate limit (HTTP 429 +
short `Retry-After`), **-32006 monthly quota exhausted** (HTTP 429 + `Retry-After` = seconds
until the reset), -32601 method not allowed, -32602 params, -32002 node unavailable (502).
Every 429 carries `error.data.reason` (`rate_limited`, `tx_rate_limited`, `quota_exhausted`).

## Quota headers, alerts and grace (`[quota]`)

Every authenticated reply (`/v1/rpc`, `/v1/usage`, `/v1/stream`), including errors, carries:

| Header | Meaning |
|---|---|
| `X-Quota-Limit` | the key's monthly quota in units (tier quota, grace not included) |
| `X-Quota-Remaining` | units left this month (never below 0) |
| `X-Quota-Reset` | next reset, unix seconds (1st of next month, 00:00 UTC) |

CORS exposes these and `Retry-After` to the allowed browser origins.

**Monthly quota exhausted** returns HTTP 429 with

```json
{"jsonrpc":"2.0","id":1,"error":{"code":-32006,
 "message":"monthly quota of 300000 units used on the free tier; resets 2027-01-01T00:00:00Z (1st of the month 00:00 UTC). Do not retry before the reset. More units: upgrade at https://falcon-fpl.com/developers/pricing",
 "data":{"reason":"quota_exhausted","tier":"free","monthly_quota":300000,"reset":"2027-01-01T00:00:00Z",
         "reset_unix":1798761600,"retry_after_secs":1468800,"upgrade_url":"https://falcon-fpl.com/developers/pricing"}}}
```

Clients must **stop** until `reset_unix` (or upgrade); retrying cannot succeed. Refused
requests are never charged, but they are counted. A rate-limit 429 (-32005) is different:
wait `Retry-After` seconds (usually 1) and retry with backoff. See `docs/CLIENTS.md`.

**Usage**: `GET /v1/usage` returns `units_used`, `units_remaining`, `reset`, `grace_units`,
`units_by_method`, `rejected_by` (`"method:reason"` counts) and `alerts_sent_pct`. Per-method
units and rejections are persisted in `usage.json` and exported on `/metrics` as
`fpl_gateway_key_units_total{key_id}`, `fpl_gateway_key_method_units{key_id,method}` and
`fpl_gateway_key_rejected{key_id,method,reason}` (public key ids only, current month).

**Alerts**: when a key crosses each threshold (default 80% and 100% of its quota) the
gateway raises one alert per key per month: always a WARN log line (target
`fpl_gateway::quota_alert`), plus optionally a JSONL file and a webhook. The gateway had no
notification channel before this, so the webhook is new and off until configured
(`alert_webhook_format = "discord"` posts `{"content": "..."}`, so a Discord channel webhook works).

**Grace**: `grace_pct` lets a key run that percent past its quota before the hard stop.
Default 0 = unchanged behaviour. Grace units are never shown in `X-Quota-Remaining`.

```toml
[quota]                      # whole section optional; these are the defaults
grace_pct = 0.0
alert_thresholds_pct = [80, 100]
alert_webhook_url = ""       # https:// (or loopback http). Empty = log only
alert_webhook_format = "json"            # or "discord"
alert_webhook_token_env = "FPL_GATEWAY_ALERT_WEBHOOK_TOKEN"   # env var NAME (optional bearer)
# alerts_path = "/var/lib/fpl-gateway/quota-alerts.jsonl"
upgrade_url = "https://falcon-fpl.com/developers/pricing"
```

Other routes: `GET /v1/health` (gateway + node probe, no key), `GET /v1/tiers`,
`GET /v1/usage` (caller's own month-to-date usage), `POST /v1/stream/session`
(short-lived SSE ticket), `GET /v1/stream?channels=book:BTC4-FPL,trades:BTC4-FPL,ticker:BTC4-FPL`
(SSE; send the API key or a ticket), `GET /metrics` on the metrics
listener, `POST /v1/billing/stripe/webhook` (stub; 404 unless enabled).

Streaming is charged at 1 unit to open and 1 unit per minute while open.
Free keys may hold 2 concurrent streams (Builder 4, Scale 8).
Candle and 24h times are **observer** arrival, not verified trade time.

`fpl_status` is forced `brief` at the node and then trimmed in the gateway so
Cloud users get tip height, version, and a slim rails summary only.

[market_data] (off by default) points at the fills-store API on beartec-brain:

```toml
[market_data]
enabled = true
url = "http://100.96.215.37:9478"
token_env = "FPL_GATEWAY_MARKET_TOKEN"
timeout_ms = 5000
```

## Abuse limits (`[abuse]`, all optional)
Unauthenticated surfaces are capped so they can't be used to hammer the node:

| Key | Default | Meaning |
|---|---|---|
| `health_rps` / `health_burst` | 5 / 20 | gateway-wide bucket for `GET /v1/health` (429 + `Retry-After`) |
| `health_max_concurrent` | 2 | node probes in flight; extra callers get the cached answer (503 if none) |
| `health_cache_ms` | 1000 | health result cache; repeat calls inside it never reach the node |
| `unauth_ip_rps` / `unauth_ip_burst` | 1 / 10 | missing/invalid key, per client IP (last `X-Forwarded-For` hop, set by Caddy) |
| `unauth_global_rps` / `unauth_global_burst` | 20 / 50 | missing/invalid key, gateway-wide |
| `max_tracked_ips` | 10000 | per-IP map is cleared when it grows past this |

Over budget, a bad/missing key gets 429 (-32005) instead of 401. Valid keys are never
affected by the unauthenticated budget.

CORS: `cors_origins` defaults to `["https://falcon-fpl.com", "https://www.beartec.uk"]`
(exact match, origin echoed). `"*"` still works but must be set explicitly and logs a warning.

Node replies: `fpl_orderBook`, `fpl_openOrders` and `fpl_fills` all accept the node's
`order_book` reply (what fd-pl v2.10.4 sends; checked against the live seed node);
`open_orders` / `fills` are accepted for forward compatibility. A reply of any other
type returns 502 "unexpected node reply" instead of being passed through.

## Keys and metering
Keys are `fplk_` + 64 hex, shown once by `fpl-gatewayd new-key`, stored only as
SHA-256 in `keys.json`, reloaded on SIGHUP. Usage per key/month (units, requests,
rejections, units per method, rejections per method and reason, alerts already sent) is
written atomically to `/var/lib/fpl-gateway/usage.json` every 30 s and on shutdown.
Older `usage.json` files without the new fields load unchanged.

Give every service its own key (one per bot / collector / app). A shared key means one
busy client can use up the quota for all of them, and usage can't be told apart.

## Portal keys (`[portal]`, off by default)

Self-serve keys bought via Stripe are minted by the Falcon Cloud portal
(Falcon-faucet-wallet, Postgres `falcon_cloud_keys` = SSOT). With
`[portal] enabled = true` the gateway polls the portal's internal export
(hashes only, never plaintext) every `interval_secs` and merges it with
`keys.json`:

```toml
[portal]
enabled = true
url = "https://falcon-fpl.com/api/falcon-cloud/internal/keys"
token_env = "FPL_GATEWAY_PORTAL_TOKEN"   # env var NAME; value = portal's FALCON_CLOUD_EXPORT_TOKEN
interval_secs = 60
timeout_ms = 5000
```

- `keys.json` (ops/local keys) always wins: a portal row with the same `id` or `sha256` is ignored.
- `disabled = true` rows and rows with an unknown/null tier never authenticate.
- Fetch failure keeps the last good portal snapshot (fail-static); restart starts with keys.json only until the first successful pull.
- SIGHUP still reloads `keys.json` and re-merges the current portal snapshot.

## Tests
```bash
scripts/test.sh     # cargo test --locked --all-targets: unit + mock-node integration
```
Standalone cargo workspace like `tools/fpl-operator`. No CI.
