//! Normalize Alertmanager v4 and Grafana unified-alerting webhook bodies.

use std::collections::BTreeMap;

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::model::NormalizedAlert;

const GRAFANA_LABELS: [&str; 2] = ["__alert_rule_uid__", "grafana_folder"];

fn strings(value: Option<&Value>) -> BTreeMap<String, String> {
    value
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        v.as_str()
                            .map(String::from)
                            .unwrap_or_else(|| v.to_string()),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

fn is_grafana(payload: &Value, alerts: &[Value]) -> bool {
    payload.get("orgId").is_some()
        || alerts.iter().any(|a| {
            GRAFANA_LABELS
                .iter()
                .any(|l| a.pointer(&format!("/labels/{l}")).is_some())
        })
}

// Only query identifiers survive intake. Never store annotations, arbitrary
// label maps, the raw fingerprint or the original body, even for retry.
fn one(
    alert: &Value,
    source: &str,
    envelope_status: &str,
    org: &Value,
) -> Result<NormalizedAlert, &'static str> {
    let raw = alert
        .get("labels")
        .and_then(Value::as_object)
        .ok_or("missing_labels")?;
    if raw.len() > 64 || !raw.values().all(Value::is_string) {
        return Err("invalid_labels");
    }
    let labels = strings(alert.get("labels"));
    let name = labels
        .get("alertname")
        .filter(|s| !s.trim().is_empty())
        .ok_or("missing_alertname")?;
    let status = match alert.get("status") {
        Some(v) => v.as_str().ok_or("invalid_status")?,
        None => envelope_status,
    };
    if !matches!(status, "firing" | "resolved") {
        return Err("invalid_status");
    }
    let hash = |value: &str| format!("{:x}", Sha256::digest(value));
    let fingerprint = match alert.get("fingerprint").and_then(Value::as_str) {
        Some(f) if !f.is_empty() => hash(&serde_json::json!([org, f, labels]).to_string()),
        _ => hash(&serde_json::json!([org, labels]).to_string()),
    };
    let clean = |s: &str| {
        crate::queries::safe_label(s)
            .unwrap_or("[invalid]")
            .to_owned()
    };
    let name = clean(name);
    let severity = match labels
        .get("severity")
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some(s @ ("info" | "warning" | "critical" | "none")) => s.to_owned(),
        _ => "unknown".into(),
    };
    let labels = labels
        .into_iter()
        .filter(|(k, _)| {
            matches!(
                k.as_str(),
                "namespace" | "pod" | "service" | "deployment" | "app"
            )
        })
        .map(|(k, v)| (k, clean(&v)))
        .collect();
    Ok(NormalizedAlert {
        source: source.into(),
        fingerprint,
        name,
        status: status.into(),
        severity,
        annotations: BTreeMap::new(),
        labels,
        starts_at: hash(alert.get("startsAt").and_then(Value::as_str).unwrap_or("")),
    })
}

/// `Err(reason)` means the body is not a usable alert envelope.
pub fn normalize(payload: &Value) -> Result<Vec<NormalizedAlert>, &'static str> {
    let obj = payload.as_object().ok_or("payload_not_object")?;
    let alerts = obj
        .get("alerts")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .ok_or("alerts_missing_or_empty")?;
    if !alerts.iter().all(Value::is_object) {
        return Err("alerts_not_objects");
    }
    let source = if is_grafana(payload, alerts) {
        "grafana"
    } else {
        "alertmanager"
    };
    if obj.get("orgId").is_some_and(|id| !id.is_u64()) {
        return Err("invalid_org");
    }
    let envelope = obj
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("firing");
    alerts
        .iter()
        .map(|a| one(a, source, envelope, &payload["orgId"]))
        .collect()
}
