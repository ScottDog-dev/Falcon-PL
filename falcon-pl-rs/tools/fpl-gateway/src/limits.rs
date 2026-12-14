//! Per-key token buckets (rps + tx-submit/min) and monthly quotas with usage metering.

use crate::config::{Config, Tier};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::time::Instant;

#[derive(Debug)]
pub struct Bucket {
    tokens: f64,
    cap: f64,
    rate: f64,
    last: Instant,
}

impl Bucket {
    pub fn new(rate_per_sec: f64, cap: f64, now: Instant) -> Self {
        Self { tokens: cap, cap, rate: rate_per_sec, last: now }
    }
    /// Take one token. Err(retry_after_secs) when empty.
    pub fn take(&mut self, now: Instant) -> Result<(), u64> {
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + dt * self.rate).min(self.cap);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else {
            Err(((1.0 - self.tokens) / self.rate).ceil().max(1.0) as u64)
        }
    }
}

/// Calendar month (UTC) as "YYYY-MM" from unix seconds.
pub fn month_of(unix_secs: u64) -> String {
    // Civil-from-days (Howard Hinnant).
    let z = (unix_secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}")
}

pub fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct KeyUsage {
    pub month: String,
    /// Quota units used this month (submit_tx costs more, see allowlist).
    pub units: u64,
    pub requests: u64,
    pub tx_submits: u64,
    pub rejected: u64,
    /// Units charged this month, by method ("fpl_fills", "stream", ...).
    #[serde(default)]
    pub methods: BTreeMap<String, u64>,
    /// Requests refused this month, by "method:reason" (quota_exhausted, rate_limited, tx_rate_limited).
    #[serde(default)]
    pub rejected_by: BTreeMap<String, u64>,
    /// Alert thresholds (percent of the monthly quota) already raised this month.
    #[serde(default)]
    pub alerts_sent: Vec<u8>,
}

/// One quota alert (a key crossed threshold_pct of its monthly quota).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct QuotaAlert {
    pub key_id: String,
    pub tier: Tier,
    pub threshold_pct: u8,
    pub units: u64,
    pub monthly_quota: u64,
    pub month: String,
    pub reset_unix: u64,
}

/// Month-to-date view used for the X-Quota-* headers and /v1/usage.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct QuotaStatus {
    /// The tier's monthly quota (grace excluded).
    pub limit: u64,
    pub used: u64,
    /// limit - used, floored at 0 (grace units are not advertised as remaining).
    pub remaining: u64,
    /// Next reset: 1st of next month 00:00 UTC, unix seconds.
    pub reset_unix: u64,
}

/// Hard ceiling = quota + grace_pct% of it.
pub fn hard_limit(quota: u64, grace_pct: f64) -> u64 {
    if grace_pct <= 0.0 {
        return quota;
    }
    quota.saturating_add(((quota as f64) * grace_pct / 100.0).floor() as u64)
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (yoe + era * 400 + if m <= 2 { 1 } else { 0 }, m, d)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = m as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// 1st of the next calendar month, 00:00 UTC (unix seconds).
pub fn next_month_start(unix_secs: u64) -> u64 {
    let (y, m, _) = civil_from_days((unix_secs / 86_400) as i64);
    let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
    (days_from_civil(ny, nm, 1) * 86_400) as u64
}

/// RFC 3339 UTC, e.g. "2027-01-01T00:00:00Z".
pub fn iso_utc(unix_secs: u64) -> String {
    let (y, m, d) = civil_from_days((unix_secs / 86_400) as i64);
    let s = unix_secs % 86_400;
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", s / 3600, (s / 60) % 60, s % 60)
}

#[derive(Debug, PartialEq)]
pub enum Deny {
    RateLimited { retry_after: u64 },
    TxRateLimited { retry_after: u64 },
    /// Monthly quota (plus any configured grace) used up. Retrying will not
    /// help before reset_unix (1st of next month 00:00 UTC).
    QuotaExhausted { quota: u64, reset_unix: u64 },
}

struct KeyState {
    rps: Bucket,
    tx: Bucket,
    tier: Tier,
}

pub struct Limiter {
    state: Mutex<HashMap<String, KeyState>>,
    usage: Mutex<HashMap<String, KeyUsage>>,
    alerts: Mutex<Vec<QuotaAlert>>,
}

impl Limiter {
    pub fn new(usage: HashMap<String, KeyUsage>) -> Self {
        Self { state: Mutex::new(HashMap::new()), usage: Mutex::new(usage), alerts: Mutex::new(Vec::new()) }
    }

    /// Check rate + quota for key_id and, if allowed, meter cost units
    /// (method recorded as "-"). See admit_method.
    pub fn admit(&self, cfg: &Config, key_id: &str, tier: Tier, cost: u64, is_tx: bool, now: Instant, unix: u64) -> Result<(), Deny> {
        self.admit_method(cfg, key_id, tier, "-", cost, is_tx, now, unix)
    }

    /// Check rate + quota and, if allowed, meter cost units against method.
    /// Refused requests are never charged. Threshold crossings queue alerts
    /// (take them with drain_alerts).
    #[allow(clippy::too_many_arguments)]
    pub fn admit_method(&self, cfg: &Config, key_id: &str, tier: Tier, method: &str, cost: u64, is_tx: bool, now: Instant, unix: u64) -> Result<(), Deny> {
        let l = cfg.limits(tier);
        let month = month_of(unix);
        let hard = hard_limit(l.monthly_quota, cfg.quota.grace_pct);
        {
            let mut u = self.usage.lock();
            let e = u.entry(key_id.to_string()).or_default();
            if e.month != month {
                *e = KeyUsage { month: month.clone(), ..Default::default() };
            }
            if e.units + cost > hard {
                e.rejected += 1;
                *e.rejected_by.entry(format!("{method}:quota_exhausted")).or_default() += 1;
                self.queue_alerts(cfg, key_id, tier, e, l.monthly_quota, unix, true);
                return Err(Deny::QuotaExhausted { quota: l.monthly_quota, reset_unix: next_month_start(unix) });
            }
        }
        {
            let mut st = self.state.lock();
            let s = st.entry(key_id.to_string()).or_insert_with(|| KeyState {
                rps: Bucket::new(l.rps, l.burst as f64, now),
                tx: Bucket::new(l.tx_submit_per_min as f64 / 60.0, (l.tx_submit_per_min as f64 / 6.0).max(1.0), now),
                tier,
            });
            if s.tier != tier {
                // Tier changed (key file reload): fresh buckets at the new limits.
                *s = KeyState {
                    rps: Bucket::new(l.rps, l.burst as f64, now),
                    tx: Bucket::new(l.tx_submit_per_min as f64 / 60.0, (l.tx_submit_per_min as f64 / 6.0).max(1.0), now),
                    tier,
                };
            }
            let deny = if let Err(r) = s.rps.take(now) {
                Some(Deny::RateLimited { retry_after: r })
            } else if is_tx {
                s.tx.take(now).err().map(|r| Deny::TxRateLimited { retry_after: r })
            } else {
                None
            };
            if let Some(d) = deny {
                let reason = if matches!(d, Deny::TxRateLimited { .. }) { "tx_rate_limited" } else { "rate_limited" };
                let mut u = self.usage.lock();
                let e = u.entry(key_id.to_string()).or_default();
                e.rejected += 1;
                *e.rejected_by.entry(format!("{method}:{reason}")).or_default() += 1;
                return Err(d);
            }
        }
        let mut u = self.usage.lock();
        let e = u.entry(key_id.to_string()).or_default();
        e.units += cost;
        e.requests += 1;
        if is_tx {
            e.tx_submits += 1;
        }
        *e.methods.entry(method.to_string()).or_default() += cost;
        self.queue_alerts(cfg, key_id, tier, e, l.monthly_quota, unix, false);
        Ok(())
    }

    /// Queue one alert per newly crossed threshold. When the key is refused for
    /// quota, every threshold <= 100% counts as crossed (a 5-unit call can jump
    /// the line without landing exactly on it).
    #[allow(clippy::too_many_arguments)]
    fn queue_alerts(&self, cfg: &Config, key_id: &str, tier: Tier, e: &mut KeyUsage, quota: u64, unix: u64, exhausted: bool) {
        if quota == 0 {
            return;
        }
        for &th in &cfg.quota.alert_thresholds_pct {
            let crossed = (e.units as u128) * 100 >= (quota as u128) * (th as u128) || (exhausted && th <= 100);
            if crossed && !e.alerts_sent.contains(&th) {
                e.alerts_sent.push(th);
                self.alerts.lock().push(QuotaAlert {
                    key_id: key_id.to_string(),
                    tier,
                    threshold_pct: th,
                    units: e.units,
                    monthly_quota: quota,
                    month: e.month.clone(),
                    reset_unix: next_month_start(unix),
                });
            }
        }
    }

    /// Take queued alerts (the server logs and delivers them).
    pub fn drain_alerts(&self) -> Vec<QuotaAlert> {
        std::mem::take(&mut *self.alerts.lock())
    }

    /// Month-to-date quota view for key_id.
    pub fn status(&self, cfg: &Config, key_id: &str, tier: Tier, unix: u64) -> QuotaStatus {
        let limit = cfg.limits(tier).monthly_quota;
        let month = month_of(unix);
        let used = self.usage.lock().get(key_id).filter(|u| u.month == month).map(|u| u.units).unwrap_or(0);
        QuotaStatus { limit, used, remaining: limit.saturating_sub(used), reset_unix: next_month_start(unix) }
    }

    pub fn usage(&self, key_id: &str) -> Option<KeyUsage> {
        self.usage.lock().get(key_id).cloned()
    }

    pub fn snapshot(&self) -> HashMap<String, KeyUsage> {
        self.usage.lock().clone()
    }

    pub fn load_usage(path: &std::path::Path) -> HashMap<String, KeyUsage> {
        std::fs::read_to_string(path).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
    }

    /// Atomic write (tmp + rename).
    pub fn flush(&self, path: &std::path::Path) -> std::io::Result<()> {
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(&self.snapshot())?)?;
        std::fs::rename(tmp, path)
    }
}

/// Single shared token bucket (gateway-wide limits).
pub struct SharedBucket(Mutex<Bucket>);

impl SharedBucket {
    pub fn new(rate: f64, burst: u32, now: Instant) -> Self {
        Self(Mutex::new(Bucket::new(rate, burst as f64, now)))
    }
    pub fn take(&self, now: Instant) -> Result<(), u64> {
        self.0.lock().take(now)
    }
}

/// Per-client token buckets with a bounded map (cleared when it grows past `max`).
pub struct ClientBuckets {
    map: Mutex<HashMap<String, Bucket>>,
    rate: f64,
    burst: f64,
    max: usize,
}

impl ClientBuckets {
    pub fn new(rate: f64, burst: u32, max: usize) -> Self {
        Self { map: Mutex::new(HashMap::new()), rate, burst: burst as f64, max }
    }
    pub fn take(&self, client: &str, now: Instant) -> Result<(), u64> {
        let mut m = self.map.lock();
        if !m.contains_key(client) && m.len() >= self.max {
            m.clear();
        }
        m.entry(client.to_string()).or_insert_with(|| Bucket::new(self.rate, self.burst, now)).take(now)
    }
    pub fn len(&self) -> usize {
        self.map.lock().len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
