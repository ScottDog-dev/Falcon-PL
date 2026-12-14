# Falcon Cloud RPC: client guidance (quotas, 429s, backoff)

Applies to every caller of https://rpc.falcon-fpl.com/v1/rpc, including our own bots.

## The rules

1. **One key per service.** Never share a key between bots, collectors and apps.
2. **Read the quota headers** on every reply: X-Quota-Limit, X-Quota-Remaining,
   X-Quota-Reset (unix seconds, the 1st of next month 00:00 UTC). Slow down or alert
   yourself well before Remaining reaches 0. GET /v1/usage gives the same numbers plus a
   per-method breakdown.
3. **HTTP 429 with error.code -32006 / error.data.reason "quota_exhausted" means STOP.**
   The monthly quota is used up and no retry can succeed before the reset. Do not
   retry, do not loop. Stop calling until error.data.reset_unix (Retry-After says the same
   in seconds), or upgrade (error.data.upgrade_url). Log it once.
4. **HTTP 429 with error.code -32005 (reason rate_limited / tx_rate_limited)** is a short
   rate limit: wait Retry-After seconds, then retry with exponential backoff and jitter,
   at most a few times.
5. **502 / 503** (node unavailable / gateway busy): retry with backoff.
6. Refused calls are not charged, but they are counted and they burn your rate budget.
7. Poll no faster than you need. Cache: fpl_status and fpl_orderBook rarely need more
   than one call every few seconds per process.

Older gateways answered a used-up quota with -32005 and the text "monthly quota". Treat
that message the same way as -32006.

## Python

```python
import json, time, urllib.request, urllib.error

class QuotaExhausted(Exception):
    def __init__(self, reset_unix):
        super().__init__(f"monthly quota used; resets at {reset_unix}")
        self.reset_unix = reset_unix

def fpl_rpc(key, method, params=None, tries=4):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).encode()
    for attempt in range(tries):
        req = urllib.request.Request("https://rpc.falcon-fpl.com/v1/rpc", data=body,
            headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                remaining = int(r.headers.get("X-Quota-Remaining", "-1"))
                out = json.load(r)
            if out.get("error"):
                raise RuntimeError(out["error"])
            return out["result"], remaining
        except urllib.error.HTTPError as e:
            raw = e.read().decode(errors="replace")
            err = (json.loads(raw or "{}").get("error") or {}) if raw.startswith("{") else {}
            data = err.get("data") or {}
            if e.code == 429 and (err.get("code") == -32006 or data.get("reason") == "quota_exhausted"
                                  or "monthly quota" in err.get("message", "")):
                raise QuotaExhausted(data.get("reset_unix") or int(e.headers.get("X-Quota-Reset", "0")))
            if e.code in (429, 502, 503) and attempt + 1 < tries:
                wait = int(e.headers.get("Retry-After", "1"))
                time.sleep(min(wait, 30) * (2 ** attempt))
                continue
            raise
```

A loop that polls should catch QuotaExhausted and sleep until reset_unix (or exit and
let its timer try again later), never spin.

## TypeScript

```ts
export class QuotaExhausted extends Error {
  constructor(public resetUnix: number) { super("monthly quota used; resets " + resetUnix) }
}

export async function fplRpc(key: string, method: string, params: object = {}, tries = 4) {
  for (let attempt = 0; ; attempt++) {
    const r = await fetch("https://rpc.falcon-fpl.com/v1/rpc", {
      method: "POST",
      headers: { authorization: "Bearer " + key, "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    })
    const body = await r.json().catch(() => ({}))
    if (r.status === 429) {
      const err = body.error ?? {}
      if (err.code === -32006 || err.data?.reason === "quota_exhausted" || /monthly quota/.test(err.message ?? "")) {
        throw new QuotaExhausted(err.data?.reset_unix ?? Number(r.headers.get("x-quota-reset")))
      }
    }
    if ([429, 502, 503].includes(r.status) && attempt + 1 < tries) {
      const wait = Number(r.headers.get("retry-after") ?? 1)
      await new Promise((res) => setTimeout(res, Math.min(wait, 30) * 1000 * 2 ** attempt))
      continue
    }
    if (body.error) throw new Error(body.error.message)
    return { result: body.result, remaining: Number(r.headers.get("x-quota-remaining") ?? -1) }
  }
}
```

Browsers can read the X-Quota-* and Retry-After headers from the allowed origins (CORS
exposes them).

## Alerts for operators

The gateway raises one alert per key per month at each configured threshold (default
80% and 100%): a WARN log line (target fpl_gateway::quota_alert), plus the optional
JSONL file and webhook in [quota]. See README.md.
