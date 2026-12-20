//! Bounded, read-only query plan. Alert labels are untrusted: only a strict
//! allowlist is interpolated, otherwise the query is refused and shows up as a gap.

use crate::model::{NormalizedAlert, QuerySpec};

pub const PROM: &str = "prometheus_query";
pub const LOKI: &str = "loki_query";
pub const TEMPO: &str = "tempo_search";

pub const STILL_FIRING: &str = "still_firing";
pub const RESTARTS: &str = "restarts";
pub const NOT_READY: &str = "not_ready";
pub const LOG_VOLUME: &str = "log_volume";
pub const LOG_ERRORS: &str = "log_errors";
pub const ERROR_TRACES: &str = "error_traces";
pub const EDGE_5XX: &str = "edge_5xx";
pub const EDGE_VOLUME: &str = "edge_volume";

const EDGE_METRIC: &str = "cloudflared_tunnel_response_by_code";

pub fn safe_label(value: &str) -> Option<&str> {
    let v = value.trim();
    let ok = !v.is_empty()
        && v.len() <= 128
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b));
    ok.then_some(v)
}

fn spec(
    tool: &'static str,
    purpose: &'static str,
    expr: Option<String>,
    window_s: u64,
    reason: &str,
) -> QuerySpec {
    QuerySpec {
        tool,
        purpose,
        expr,
        window_s,
        skip_reason: reason.into(),
    }
}

fn scope(alert: &NormalizedAlert) -> Result<String, String> {
    let ns = alert
        .labels
        .get("namespace")
        .ok_or("missing_label:namespace")?;
    let ns = safe_label(ns).ok_or("unsafe_label:namespace")?;
    let mut matchers = format!("namespace=\"{ns}\"");
    if let Some(pod) = alert.labels.get("pod") {
        let pod = safe_label(pod).ok_or("unsafe_label:pod")?;
        matchers.push_str(&format!(",pod=\"{pod}\""));
    }
    Ok(matchers)
}

fn scoped(alert: &NormalizedAlert, w: u64) -> Vec<QuerySpec> {
    let scope = scope(alert);
    let build = |tool, purpose, make: &dyn Fn(&str) -> String| match &scope {
        Ok(m) => spec(tool, purpose, Some(make(m)), w, ""),
        Err(reason) => spec(tool, purpose, None, w, reason),
    };
    vec![
        build(PROM, RESTARTS, &|m| {
            format!("sum(increase(kube_pod_container_status_restarts_total{{{m}}}[{w}s]))")
        }),
        build(PROM, NOT_READY, &|m| {
            format!("sum(kube_pod_status_ready{{{m},condition=\"false\"}})")
        }),
        build(LOKI, LOG_VOLUME, &|m| {
            format!("sum(count_over_time({{{m}}}[{w}s]))")
        }),
        build(LOKI, LOG_ERRORS, &|m| {
            format!("sum(count_over_time({{{m}}} |~ \"(?i)(error|panic|fatal)\" [{w}s]))")
        }),
    ]
}

fn firing(alert: &NormalizedAlert, w: u64) -> QuerySpec {
    match safe_label(&alert.name) {
        Some(n) => spec(
            PROM,
            STILL_FIRING,
            Some(format!(
                "count(ALERTS{{alertname=\"{n}\",alertstate=\"firing\"}})"
            )),
            w,
            "",
        ),
        None => spec(PROM, STILL_FIRING, None, w, "unsafe_label:alertname"),
    }
}

fn traces(alert: &NormalizedAlert, w: u64) -> QuerySpec {
    let raw = ["service", "deployment", "app"]
        .iter()
        .find_map(|k| alert.labels.get(*k));
    match raw.map(|v| safe_label(v)) {
        None => spec(TEMPO, ERROR_TRACES, None, w, "missing_label:service"),
        Some(None) => spec(TEMPO, ERROR_TRACES, None, w, "unsafe_label:service"),
        Some(Some(s)) => spec(
            TEMPO,
            ERROR_TRACES,
            Some(format!("service.name={s} status=error")),
            w,
            "",
        ),
    }
}

/// Tunnel-wide response counters: aggregate only, no API or cause attribution.
fn edge(w: u64) -> Vec<QuerySpec> {
    vec![
        spec(
            PROM,
            EDGE_5XX,
            Some(format!(
                "sum(increase({EDGE_METRIC}{{status_code=~\"5..\"}}[{w}s]))"
            )),
            w,
            "",
        ),
        spec(
            PROM,
            EDGE_VOLUME,
            Some(format!("sum(increase({EDGE_METRIC}[{w}s]))")),
            w,
            "",
        ),
    ]
}

pub fn plan(alert: &NormalizedAlert, window_s: u64) -> Vec<QuerySpec> {
    let mut all = vec![firing(alert, window_s)];
    all.extend(scoped(alert, window_s));
    all.push(traces(alert, window_s));
    all.extend(edge(window_s));
    all
}
