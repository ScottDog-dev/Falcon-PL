//! Prometheus text metrics. Request counters are labelled tier/method/outcome;
//! the per-key usage series use the public, non-secret key id (never the key, never IPs).

use parking_lot::Mutex;
use crate::limits::KeyUsage;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;

#[derive(Default)]
pub struct Metrics {
    requests: Mutex<BTreeMap<(String, String, String), u64>>,
    upstream_errors: Mutex<BTreeMap<String, u64>>,
    latency_ms_sum: Mutex<BTreeMap<String, (u64, u64)>>,
}

impl Metrics {
    pub fn req(&self, tier: &str, method: &str, outcome: &str) {
        *self.requests.lock().entry((tier.into(), method.into(), outcome.into())).or_default() += 1;
    }
    pub fn upstream_err(&self, kind: &str) {
        *self.upstream_errors.lock().entry(kind.into()).or_default() += 1;
    }
    pub fn latency(&self, method: &str, ms: u64) {
        let mut l = self.latency_ms_sum.lock();
        let e = l.entry(method.into()).or_default();
        e.0 += ms;
        e.1 += 1;
    }
    pub fn render(&self, keys_loaded: usize) -> String {
        let mut s = String::new();
        s.push_str("# HELP fpl_gateway_requests_total Gateway requests by tier, method and outcome.\n# TYPE fpl_gateway_requests_total counter\n");
        for ((t, m, o), n) in self.requests.lock().iter() {
            let _ = writeln!(s, "fpl_gateway_requests_total{{tier=\"{t}\",method=\"{m}\",outcome=\"{o}\"}} {n}");
        }
        s.push_str("# HELP fpl_gateway_upstream_errors_total Node RPC failures.\n# TYPE fpl_gateway_upstream_errors_total counter\n");
        for (k, n) in self.upstream_errors.lock().iter() {
            let _ = writeln!(s, "fpl_gateway_upstream_errors_total{{kind=\"{k}\"}} {n}");
        }
        s.push_str("# TYPE fpl_gateway_upstream_latency_ms_sum counter\n# TYPE fpl_gateway_upstream_latency_ms_count counter\n");
        for (m, (sum, c)) in self.latency_ms_sum.lock().iter() {
            let _ = writeln!(s, "fpl_gateway_upstream_latency_ms_sum{{method=\"{m}\"}} {sum}");
            let _ = writeln!(s, "fpl_gateway_upstream_latency_ms_count{{method=\"{m}\"}} {c}");
        }
        let _ = writeln!(s, "# TYPE fpl_gateway_keys_loaded gauge\nfpl_gateway_keys_loaded {keys_loaded}");
        s
    }
}

fn esc(v: &str) -> String {
    v.chars().filter(|c| *c != '"' && *c != '\\' && *c != '\n').collect()
}

/// Per-key month-to-date series from the limiter's usage map (current month only).
pub fn render_key_usage(usage: &HashMap<String, KeyUsage>, month: &str) -> String {
    let mut s = String::new();
    let mut ids: Vec<&String> = usage.keys().filter(|k| usage[*k].month == month).collect();
    ids.sort();
    s.push_str("# HELP fpl_gateway_key_units_total Month-to-date quota units charged, by key id.\n# TYPE fpl_gateway_key_units_total gauge\n");
    for id in &ids {
        let _ = writeln!(s, "fpl_gateway_key_units_total{{key_id=\"{}\"}} {}", esc(id), usage[*id].units);
    }
    s.push_str("# HELP fpl_gateway_key_method_units Month-to-date quota units charged, by key id and method.\n# TYPE fpl_gateway_key_method_units gauge\n");
    for id in &ids {
        for (m, n) in &usage[*id].methods {
            let _ = writeln!(s, "fpl_gateway_key_method_units{{key_id=\"{}\",method=\"{}\"}} {n}", esc(id), esc(m));
        }
    }
    s.push_str("# HELP fpl_gateway_key_rejected Month-to-date refused requests, by key id, method and reason.\n# TYPE fpl_gateway_key_rejected gauge\n");
    for id in &ids {
        for (k, n) in &usage[*id].rejected_by {
            let (m, r) = k.split_once(':').unwrap_or((k.as_str(), "-"));
            let _ = writeln!(s, "fpl_gateway_key_rejected{{key_id=\"{}\",method=\"{}\",reason=\"{}\"}} {n}", esc(id), esc(m), esc(r));
        }
    }
    s
}
