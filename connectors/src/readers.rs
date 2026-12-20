//! Read-only context readers. The only transport capability is `HttpGet`; there is
//! no method that can change Prometheus, Loki or Tempo.

use std::collections::HashMap;

use jaak_rig_core::redact::redact;
use serde_json::Value;

use crate::model::{ContextItem, QuerySpec, Status};
use crate::queries::{LOKI, PROM, TEMPO};

pub const MAX_BODY_BYTES: usize = 256 * 1024;

pub trait HttpGet: Send + Sync {
    fn get(&self, url: &str, query: &[(&str, String)]) -> Result<String, String>;
}

pub trait ContextReader: Send + Sync {
    fn run(&self, spec: &QuerySpec) -> ContextItem;
}

fn item(spec: &QuerySpec, status: Status, value: Option<f64>, detail: &str) -> ContextItem {
    ContextItem {
        purpose: spec.purpose.into(),
        tool: spec.tool.into(),
        expr: spec.expr.clone().unwrap_or_default(),
        status,
        value,
        detail: redact(detail),
    }
}

pub fn skipped(spec: &QuerySpec, reason: &str) -> ContextItem {
    item(spec, Status::Skipped, None, reason)
}

fn vector_total(body: &Value) -> Result<Option<f64>, String> {
    if body.get("status").and_then(Value::as_str) != Some("success") {
        return Err("unexpected response envelope".into());
    }
    let result = body
        .pointer("/data/result")
        .and_then(Value::as_array)
        .ok_or("unexpected result type")?;
    if result.is_empty() {
        return Ok(None);
    }
    result
        .iter()
        .try_fold(0.0, |acc, s| {
            let raw = s
                .pointer("/value/1")
                .and_then(Value::as_str)
                .ok_or("sample without value")?;
            let v = raw.parse::<f64>().map_err(|e| e.to_string())?;
            if v < 0.0 || !(acc + v).is_finite() {
                return Err("invalid counter".into());
            }
            Ok(acc + v)
        })
        .map(Some)
}

fn trace_count(body: &Value) -> Result<Option<f64>, String> {
    let traces = body
        .get("traces")
        .and_then(Value::as_array)
        .ok_or("unexpected response shape")?;
    Ok((!traces.is_empty()).then_some(traces.len() as f64))
}

fn fetch(http: &dyn HttpGet, url: &str, params: &[(&str, String)]) -> Result<Value, String> {
    let text = http
        .get(url, params)
        .map_err(|_| "read failed".to_owned())?;
    if text.len() > MAX_BODY_BYTES {
        return Err("response too large".into());
    }
    serde_json::from_str(&text).map_err(|e| format!("invalid json: {e}"))
}

pub struct HttpReaders<'a> {
    http: &'a dyn HttpGet,
    bases: HashMap<&'static str, String>,
}

impl<'a> HttpReaders<'a> {
    /// A source whose base URL is `None` stays unconfigured: its queries are reported as skipped.
    pub fn new(
        http: &'a dyn HttpGet,
        prom: Option<&str>,
        loki: Option<&str>,
        tempo: Option<&str>,
    ) -> Self {
        let mut bases = HashMap::new();
        for (tool, base) in [(PROM, prom), (LOKI, loki), (TEMPO, tempo)] {
            if let Some(b) = base {
                bases.insert(tool, b.trim_end_matches('/').to_string());
            }
        }
        Self { http, bases }
    }

    fn call(&self, spec: &QuerySpec, expr: &str, base: &str) -> Result<Option<f64>, String> {
        match spec.tool {
            PROM => fetch(
                self.http,
                &format!("{base}/api/v1/query"),
                &[("query", expr.to_string())],
            )
            .and_then(|b| vector_total(&b)),
            LOKI => fetch(
                self.http,
                &format!("{base}/loki/api/v1/query"),
                &[("query", expr.to_string())],
            )
            .and_then(|b| vector_total(&b)),
            _ => fetch(
                self.http,
                &format!("{base}/api/search"),
                &[("tags", expr.to_string()), ("limit", "20".into())],
            )
            .and_then(|b| trace_count(&b)),
        }
    }
}

impl ContextReader for HttpReaders<'_> {
    fn run(&self, spec: &QuerySpec) -> ContextItem {
        let Some(expr) = spec.expr.as_deref() else {
            return skipped(spec, &spec.skip_reason);
        };
        let Some(base) = self.bases.get(spec.tool) else {
            return skipped(spec, "reader_not_configured");
        };
        match self.call(spec, expr, base) {
            Ok(Some(v)) => item(spec, Status::Ok, Some(v), ""),
            Ok(None) => item(spec, Status::Empty, None, "no data returned"),
            Err(e) => item(spec, Status::Error, None, &e),
        }
    }
}

/// Offline recording keyed by exact query expression. Absent data is never zero.
pub struct Snapshot(pub HashMap<String, Value>);
impl ContextReader for Snapshot {
    fn run(&self, spec: &QuerySpec) -> ContextItem {
        let Some(body) = spec.expr.as_ref().and_then(|expr| self.0.get(expr)) else {
            return skipped(spec, "missing_snapshot");
        };
        let result = match spec.tool {
            PROM | LOKI => vector_total(body),
            TEMPO => trace_count(body),
            _ => return skipped(spec, "unknown_tool"),
        };
        match result {
            Ok(Some(v)) => item(spec, Status::Ok, Some(v), ""),
            Ok(None) => item(spec, Status::Empty, None, ""),
            Err(_) => item(spec, Status::Error, None, "invalid_snapshot"),
        }
    }
}
