//! Deterministic classification: alert + evidence -> verdict with reasons.
//! Invariants: critical is never downgraded; there is no exclusion by environment or
//! namespace; missing, empty, failed, skipped or contradictory evidence means NeedsReview.

use crate::model::{ContextItem, Decision, NormalizedAlert, Status, Verdict};
use crate::queries::*;

pub const CONTROL_ALERTS: [&str; 2] = ["Watchdog", "InfoInhibitor"];
const LOG_ERROR_THRESHOLD: f64 = 5.0;

fn find<'a>(items: &'a [ContextItem], purpose: &str) -> Option<&'a ContextItem> {
    items.iter().find(|i| i.purpose == purpose)
}

fn positive(items: &[ContextItem], purpose: &str, min: f64) -> bool {
    find(items, purpose).is_some_and(|i| i.status == Status::Ok && i.value.unwrap_or(0.0) >= min)
}

fn signals(items: &[ContextItem]) -> Vec<&'static str> {
    [
        (RESTARTS, 1.0, "pod_restarts"),
        (NOT_READY, 1.0, "pods_not_ready"),
        (LOG_ERRORS, LOG_ERROR_THRESHOLD, "error_logs"),
        (ERROR_TRACES, 1.0, "error_traces"),
    ]
    .iter()
    .filter(|(p, min, _)| positive(items, p, *min))
    .map(|(_, _, name)| *name)
    .collect()
}

fn describe(i: &ContextItem) -> String {
    format!(
        "{}:{}={}{}",
        i.tool,
        i.purpose,
        i.status.as_str(),
        if i.detail.is_empty() {
            String::new()
        } else {
            format!("({})", i.detail)
        }
    )
}

fn gaps(items: &[ContextItem]) -> Vec<String> {
    let mut gaps = Vec::new();
    for purpose in [RESTARTS, NOT_READY, STILL_FIRING] {
        match find(items, purpose) {
            Some(i)
                if i.status == Status::Ok && i.value.is_some_and(|v| v.is_finite() && v >= 0.0) => {
            }
            other => gaps.push(
                other
                    .map(describe)
                    .unwrap_or_else(|| format!("prometheus_query:{purpose}=absent")),
            ),
        }
    }
    let volume_ok = positive(items, LOG_VOLUME, 1.0);
    let errors_ok =
        find(items, LOG_ERRORS).is_some_and(|i| i.status == Status::Ok && i.value.is_some());
    if !(volume_ok && errors_ok) {
        for purpose in [LOG_VOLUME, LOG_ERRORS] {
            gaps.push(
                find(items, purpose)
                    .map(describe)
                    .unwrap_or_else(|| format!("loki_query:{purpose}=absent")),
            );
        }
    }
    gaps
}

fn notes(items: &[ContextItem], signals: &[&str]) -> Vec<String> {
    let mut notes: Vec<String> = signals.iter().map(|s| format!("signal:{s}")).collect();
    if let Some(t) =
        find(items, ERROR_TRACES).filter(|t| matches!(t.status, Status::Error | Status::Skipped))
    {
        notes.push(format!("advisory_missing:{}", describe(t)));
    }
    if find(items, EDGE_VOLUME)
        .is_some_and(|v| !(v.status == Status::Ok && v.value.unwrap_or(0.0) >= 1.0))
    {
        notes.push("advisory_no_edge_traffic_evidence".into());
    }
    notes
}

fn early(alert: &NormalizedAlert) -> Option<Decision> {
    if alert.severity != "critical" && CONTROL_ALERTS.contains(&alert.name.as_str()) {
        return Some(Decision::new(Verdict::NotImportant, &["control_alert"]));
    }
    let critical = alert.severity == "critical";
    match (alert.status.as_str(), critical) {
        ("resolved", true) => Some(Decision::new(Verdict::Important, &["resolved_critical"])),
        ("resolved", false) => Some(Decision::new(Verdict::NotImportant, &["resolved"])),
        (_, true) => Some(Decision::new(Verdict::Important, &["severity_critical"])),
        _ if !["warning", "info"].contains(&alert.severity.as_str()) => {
            let mut d = Decision::new(Verdict::NeedsReview, &["severity_unknown"]);
            d.missing.push("severity".into());
            Some(d)
        }
        _ => None,
    }
}

fn contradictory(items: &[ContextItem], signals: &[&str]) -> bool {
    let not_firing =
        find(items, STILL_FIRING).is_some_and(|i| i.status == Status::Ok && i.value == Some(0.0));
    not_firing && !signals.is_empty()
}

pub fn decide(alert: &NormalizedAlert, items: &[ContextItem]) -> Decision {
    let sig = signals(items);
    let mut notes = notes(items, &sig);
    if let Some(mut d) = early(alert) {
        d.reasons.extend(notes);
        return d;
    }
    let gaps = gaps(items);
    let edge_5xx = positive(items, EDGE_5XX, 1.0);
    let (verdict, head) = if contradictory(items, &sig) {
        (
            Verdict::NeedsReview,
            vec!["contradictory_evidence".to_string()],
        )
    } else if !sig.is_empty() {
        let mut head = vec![format!("corroborated_by_context:{}", alert.severity)];
        if edge_5xx {
            head.push(format!("edge_5xx_correlated_with:{}", sig.join("+")));
        }
        (Verdict::Important, head)
    } else if edge_5xx {
        (Verdict::NeedsReview, vec!["unattributed_edge_5xx".into()])
    } else if !gaps.is_empty() {
        (Verdict::NeedsReview, vec!["insufficient_context".into()])
    } else {
        (
            Verdict::NotImportant,
            vec![
                "context_healthy".into(),
                format!("severity_{}", alert.severity),
            ],
        )
    };
    let mut reasons = head;
    reasons.append(&mut notes);
    Decision {
        verdict,
        reasons,
        missing: gaps,
    }
}
