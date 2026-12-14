//! Quota hardening: distinct quota_exhausted error with Retry-After to the
//! reset, X-Quota-* headers, per-key/per-method usage, threshold alerts and
//! the optional grace margin.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use fpl_gateway::auth::{self, KeyStore};
use fpl_gateway::config::{Config, Tier};
use fpl_gateway::limits::{hard_limit, iso_utc, month_of, next_month_start, Deny, KeyUsage, Limiter};
use fpl_gateway::server::{self, AppState, QUOTA_EXHAUSTED_CODE};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tower::ServiceExt;

const NOV: u64 = 1_793_600_000; // 2026-11

// ---------- pure limiter ----------

#[test]
fn reset_dates_roll_months_and_years() {
    assert_eq!(iso_utc(next_month_start(NOV)), "2026-12-01T00:00:00Z");
    let dec1 = next_month_start(NOV);
    assert_eq!(month_of(dec1), "2026-12");
    assert_eq!(iso_utc(next_month_start(dec1)), "2027-01-01T00:00:00Z");
    assert_eq!(iso_utc(next_month_start(dec1 + 31 * 86_400 - 1)), "2027-01-01T00:00:00Z");
    // leap February 2028
    let mut t = dec1;
    for _ in 0..14 {
        t = next_month_start(t);
    }
    assert_eq!(iso_utc(t), "2028-02-01T00:00:00Z");
    assert_eq!(iso_utc(next_month_start(t)), "2028-03-01T00:00:00Z");
    assert_eq!(iso_utc(0), "1970-01-01T00:00:00Z");
}

#[test]
fn grace_defaults_to_zero_and_extends_the_wall_when_set() {
    let mut cfg = Config::proposed_default();
    assert_eq!(cfg.quota.grace_pct, 0.0);
    assert_eq!(hard_limit(300_000, 0.0), 300_000);
    assert_eq!(hard_limit(300_000, 10.0), 330_000);
    cfg.tiers.get_mut(&Tier::Free).unwrap().monthly_quota = 10;
    cfg.tiers.get_mut(&Tier::Free).unwrap().burst = 1000;
    let lim = Limiter::new(HashMap::new());
    let t0 = Instant::now();
    for _ in 0..10 {
        lim.admit(&cfg, "k", Tier::Free, 1, false, t0, NOV).unwrap();
    }
    assert!(matches!(lim.admit(&cfg, "k", Tier::Free, 1, false, t0, NOV), Err(Deny::QuotaExhausted { quota: 10, .. })));
    cfg.quota.grace_pct = 20.0;
    lim.admit(&cfg, "k", Tier::Free, 1, false, t0, NOV).unwrap();
    lim.admit(&cfg, "k", Tier::Free, 1, false, t0, NOV).unwrap();
    assert!(lim.admit(&cfg, "k", Tier::Free, 1, false, t0, NOV).is_err(), "grace is a cap too");
    let st = lim.status(&cfg, "k", Tier::Free, NOV);
    assert_eq!((st.limit, st.used, st.remaining), (10, 12, 0), "grace units are never advertised as remaining");
}

#[test]
fn per_method_usage_rejections_and_alerts() {
    let mut cfg = Config::proposed_default();
    cfg.tiers.get_mut(&Tier::Free).unwrap().monthly_quota = 10;
    cfg.tiers.get_mut(&Tier::Free).unwrap().burst = 1000;
    let lim = Limiter::new(HashMap::new());
    let t0 = Instant::now();
    for i in 0..7 {
        let m = if i % 2 == 0 { "fpl_fills" } else { "fpl_status" };
        lim.admit_method(&cfg, "k", Tier::Free, m, 1, false, t0, NOV).unwrap();
    }
    assert!(lim.drain_alerts().is_empty(), "70% < 80%");
    lim.admit_method(&cfg, "k", Tier::Free, "fpl_fills", 1, false, t0, NOV).unwrap();
    let a = lim.drain_alerts();
    assert_eq!(a.len(), 1);
    assert_eq!((a[0].threshold_pct, a[0].units, a[0].monthly_quota), (80, 8, 10));
    lim.admit_method(&cfg, "k", Tier::Free, "fpl_fills", 1, false, t0, NOV).unwrap();
    assert!(lim.drain_alerts().is_empty(), "80% fires once");
    lim.admit_method(&cfg, "k", Tier::Free, "fpl_fills", 1, false, t0, NOV).unwrap();
    assert_eq!(lim.drain_alerts().iter().map(|a| a.threshold_pct).collect::<Vec<_>>(), vec![100]);
    assert!(lim.admit_method(&cfg, "k", Tier::Free, "fpl_fills", 1, false, t0, NOV).is_err());
    assert!(lim.drain_alerts().is_empty(), "no repeat after exhaustion");
    let u = lim.usage("k").unwrap();
    assert_eq!(u.units, 10);
    assert_eq!(u.methods["fpl_fills"], 7);
    assert_eq!(u.methods["fpl_status"], 3);
    assert_eq!(u.rejected_by["fpl_fills:quota_exhausted"], 1);
    assert_eq!(u.alerts_sent, vec![80, 100]);
    // next month: everything resets, alerts can fire again
    let dec = next_month_start(NOV) + 10;
    lim.admit_method(&cfg, "k", Tier::Free, "fpl_fills", 1, false, t0, dec).unwrap();
    let u = lim.usage("k").unwrap();
    assert_eq!((u.units, u.alerts_sent.len(), u.rejected_by.len()), (1, 0, 0));
}

#[test]
fn a_costly_call_that_jumps_the_wall_still_raises_100_percent() {
    let mut cfg = Config::proposed_default();
    cfg.tiers.get_mut(&Tier::Free).unwrap().monthly_quota = 7;
    cfg.tiers.get_mut(&Tier::Free).unwrap().burst = 1000;
    cfg.tiers.get_mut(&Tier::Free).unwrap().tx_submit_per_min = 6000;
    let lim = Limiter::new(HashMap::new());
    let t0 = Instant::now();
    lim.admit_method(&cfg, "k", Tier::Free, "fpl_submitTx", 5, true, t0, NOV).unwrap();
    assert!(lim.drain_alerts().is_empty(), "5/7 = 71%");
    assert!(lim.admit_method(&cfg, "k", Tier::Free, "fpl_submitTx", 5, true, t0, NOV).is_err());
    let got: Vec<u8> = lim.drain_alerts().iter().map(|a| a.threshold_pct).collect();
    assert_eq!(got, vec![80, 100]);
}

#[test]
fn rate_limit_rejections_are_recorded_by_reason() {
    let mut cfg = Config::proposed_default();
    cfg.tiers.get_mut(&Tier::Free).unwrap().burst = 1;
    cfg.tiers.get_mut(&Tier::Free).unwrap().rps = 0.001;
    let lim = Limiter::new(HashMap::new());
    let t0 = Instant::now();
    lim.admit_method(&cfg, "k", Tier::Free, "fpl_status", 1, false, t0, NOV).unwrap();
    assert!(matches!(lim.admit_method(&cfg, "k", Tier::Free, "fpl_status", 1, false, t0, NOV), Err(Deny::RateLimited { .. })));
    let u = lim.usage("k").unwrap();
    assert_eq!(u.rejected_by["fpl_status:rate_limited"], 1);
    assert_eq!(u.units, 1, "refusals are never charged");
}

#[test]
fn old_usage_json_still_loads_and_new_fields_round_trip() {
    let old = r#"{"k_old":{"month":"2026-12","units":300000,"requests":300000,"tx_submits":0,"rejected":5}}"#;
    let m: HashMap<String, KeyUsage> = serde_json::from_str(old).unwrap();
    assert_eq!(m["k_old"].units, 300_000);
    assert!(m["k_old"].methods.is_empty());
    let cfg = Config::proposed_default();
    let lim = Limiter::new(m);
    lim.admit_method(&cfg, "k_new", Tier::Builder, "fpl_fills", 1, false, Instant::now(), NOV).unwrap();
    let p = std::env::temp_dir().join(format!("fplgw-quota-usage-{}.json", std::process::id()));
    lim.flush(&p).unwrap();
    let back = Limiter::load_usage(&p);
    let _ = std::fs::remove_file(&p);
    assert_eq!(back["k_new"].methods["fpl_fills"], 1);
}

#[test]
fn quota_config_validation() {
    let mut c = Config::proposed_default();
    c.validate().unwrap();
    c.quota.grace_pct = 150.0;
    assert!(c.validate().is_err());
    c.quota.grace_pct = 5.0;
    c.quota.alert_webhook_url = "http://example.com/hook".into();
    assert!(c.validate().is_err(), "plain http to a remote host is refused");
    c.quota.alert_webhook_url = "https://example.com/hook".into();
    c.validate().unwrap();
    c.quota.alert_webhook_format = "xml".into();
    assert!(c.validate().is_err());
    // [quota] is optional in gateway.toml
    let mut v: toml::Value = toml::from_str(&toml::to_string(&Config::proposed_default()).unwrap()).unwrap();
    v.as_table_mut().unwrap().remove("quota");
    let c: Config = toml::from_str(&toml::to_string(&v).unwrap()).unwrap();
    assert_eq!(c.quota.alert_thresholds_pct, vec![80, 100]);
}

#[test]
fn per_key_metrics_render() {
    let cfg = Config::proposed_default();
    let lim = Limiter::new(HashMap::new());
    lim.admit_method(&cfg, "k_a", Tier::Free, "fpl_fills", 1, false, Instant::now(), NOV).unwrap();
    let s = fpl_gateway::metrics::render_key_usage(&lim.snapshot(), &month_of(NOV));
    assert!(s.contains("fpl_gateway_key_units_total{key_id=\"k_a\"} 1"), "{s}");
    assert!(s.contains("fpl_gateway_key_method_units{key_id=\"k_a\",method=\"fpl_fills\"} 1"), "{s}");
    let s = fpl_gateway::metrics::render_key_usage(&lim.snapshot(), "1999-01");
    assert!(!s.contains("k_a"), "other months are not exported");
}

// ---------- over HTTP ----------

async fn mock_node() -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let (r, mut w) = s.into_split();
                let mut lines = BufReader::new(r).lines();
                let Ok(Some(_)) = lines.next_line().await else { return };
                w.write_all(b"{\"type\":\"health\",\"body\":{\"ok\":true}}\n").await.unwrap();
            });
        }
    });
    addr
}

struct Fx {
    st: Arc<AppState>,
    app: axum::Router,
    key: String,
}

async fn fixture(tweak: impl FnOnce(&mut Config)) -> Fx {
    let mut cfg = Config::proposed_default();
    cfg.upstream = mock_node().await;
    tweak(&mut cfg);
    let (k, r) = auth::generate("k_free", Tier::Free, "");
    let st = AppState::new(cfg, KeyStore::from_records(vec![r]).unwrap(), Limiter::new(HashMap::new()));
    Fx { app: server::router(st.clone()), st, key: k }
}

async fn health_call(fx: &Fx) -> (StatusCode, Value, axum::http::HeaderMap) {
    let body = json!({"jsonrpc":"2.0","id":7,"method":"fpl_health","params":{}});
    let req = Request::post("/v1/rpc")
        .header("content-type", "application/json")
        .header("origin", "https://falcon-fpl.com")
        .header("authorization", format!("Bearer {}", fx.key))
        .body(Body::from(body.to_string()))
        .unwrap();
    let r = fx.app.clone().oneshot(req).await.unwrap();
    let (s, h) = (r.status(), r.headers().clone());
    let b = r.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null), h)
}

fn hnum(h: &axum::http::HeaderMap, k: &str) -> u64 {
    h.get(k).unwrap_or_else(|| panic!("missing {k}")).to_str().unwrap().parse().unwrap()
}

#[tokio::test]
async fn quota_headers_on_every_authenticated_reply() {
    let fx = fixture(|_| {}).await;
    let (s, _, h) = health_call(&fx).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(hnum(&h, "x-quota-limit"), 300_000);
    assert_eq!(hnum(&h, "x-quota-remaining"), 299_999);
    let reset = hnum(&h, "x-quota-reset");
    let now = fpl_gateway::limits::now_unix();
    assert!(reset > now && reset - now <= 31 * 86_400);
    assert_eq!(iso_utc(reset).get(8..), Some("01T00:00:00Z"));
    let expose = h.get("access-control-expose-headers").unwrap().to_str().unwrap();
    assert!(expose.contains("x-quota-remaining") && expose.contains("retry-after"));
    // /v1/usage: headers + per-method breakdown
    let r = fx.app.clone().oneshot(Request::get("/v1/usage").header("x-api-key", &fx.key).body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(hnum(r.headers(), "x-quota-remaining"), 299_999);
    let u: Value = serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(u["units_by_method"]["fpl_health"], 1);
    assert_eq!(u["units_remaining"], 299_999);
    assert_eq!(u["grace_units"], 0);
    // per-key Prometheus series
    let m = server::metrics_router(fx.st.clone()).oneshot(Request::get("/metrics").body(Body::empty()).unwrap()).await.unwrap();
    let txt = String::from_utf8(m.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(txt.contains("fpl_gateway_key_method_units{key_id=\"k_free\",method=\"fpl_health\"} 1"), "{txt}");
}

#[tokio::test]
async fn quota_exhausted_is_distinct_and_says_stop_until_reset() {
    let fx = fixture(|c| c.tiers.get_mut(&Tier::Free).unwrap().monthly_quota = 2).await;
    health_call(&fx).await;
    health_call(&fx).await;
    let (s, v, h) = health_call(&fx).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(v["error"]["code"], QUOTA_EXHAUSTED_CODE);
    assert_ne!(QUOTA_EXHAUSTED_CODE, -32005, "must differ from rate limiting");
    let d = &v["error"]["data"];
    assert_eq!(d["reason"], "quota_exhausted");
    assert_eq!(d["tier"], "free");
    assert_eq!(d["monthly_quota"], 2);
    assert!(d["upgrade_url"].as_str().unwrap().starts_with("https://"));
    let msg = v["error"]["message"].as_str().unwrap();
    assert!(msg.contains("monthly quota") && msg.contains("free tier") && msg.contains("Do not retry") && msg.contains("upgrade"), "{msg}");
    let retry = hnum(&h, "retry-after");
    assert!(retry >= 1 && retry <= 31 * 86_400);
    assert_eq!(d["retry_after_secs"], retry);
    assert_eq!(hnum(&h, "x-quota-remaining"), 0);
    assert_eq!(hnum(&h, "x-quota-reset"), d["reset_unix"].as_u64().unwrap());
}

#[tokio::test]
async fn rate_limit_keeps_minus_32005_with_reason() {
    let fx = fixture(|c| {
        c.tiers.get_mut(&Tier::Free).unwrap().burst = 1;
        c.tiers.get_mut(&Tier::Free).unwrap().rps = 0.001;
    })
    .await;
    health_call(&fx).await;
    let (s, v, h) = health_call(&fx).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(v["error"]["code"], -32005);
    assert_eq!(v["error"]["data"]["reason"], "rate_limited");
    assert!(h.contains_key("retry-after") && h.contains_key("x-quota-remaining"));
}

#[tokio::test]
async fn alerts_go_to_the_jsonl_file_and_the_webhook() {
    // one-shot HTTP sink standing in for the alert webhook
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://127.0.0.1:{}/hook", l.local_addr().unwrap().port());
    let (tx, rx) = tokio::sync::oneshot::channel::<String>();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = s.read(&mut chunk).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            let txt = String::from_utf8_lossy(&buf).to_string();
            if txt.contains("quota_alert") && txt.trim_end().ends_with('}') {
                break;
            }
        }
        s.write_all(b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\n\r\n").await.unwrap();
        let _ = tx.send(String::from_utf8_lossy(&buf).to_string());
    });
    let path = std::env::temp_dir().join(format!("fplgw-alerts-{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let p2 = path.clone();
    let fx = fixture(move |c| {
        c.tiers.get_mut(&Tier::Free).unwrap().monthly_quota = 1;
        c.quota.alert_thresholds_pct = vec![100];
        c.quota.alert_webhook_url = url;
        c.quota.alerts_path = Some(p2);
    })
    .await;
    assert_eq!(health_call(&fx).await.0, StatusCode::OK);
    let got = tokio::time::timeout(std::time::Duration::from_secs(10), rx).await.unwrap().unwrap();
    assert!(got.starts_with("POST /hook"), "{got}");
    assert!(got.contains("\"threshold_pct\":100") && got.contains("\"key_id\":\"k_free\""), "{got}");
    let file = std::fs::read_to_string(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    assert_eq!(file.lines().count(), 1);
    let rec: Value = serde_json::from_str(file.lines().next().unwrap()).unwrap();
    assert_eq!(rec["event"], "quota_alert");
    assert_eq!(rec["units"], 1);
}
