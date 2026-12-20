mod common;
use common::*;
use jaak_rig_examples::model::{Status, Verdict};
use jaak_rig_examples::rules::decide;

fn with(
    items: Vec<jaak_rig_examples::model::ContextItem>,
    purpose: &'static str,
    status: Status,
    value: Option<f64>,
) -> Vec<jaak_rig_examples::model::ContextItem> {
    let mut items: Vec<_> = items.into_iter().filter(|i| i.purpose != purpose).collect();
    items.push(item(purpose, status, value));
    items
}

#[test]
fn control_alert_is_recorded_as_not_important_with_reason() {
    let d = decide(&norm("Watchdog", "none", "demo", "firing"), &[]);
    assert_eq!(
        (d.verdict, d.reasons[0].as_str()),
        (Verdict::NotImportant, "control_alert")
    );
}

#[test]
fn critical_is_never_downgraded_even_with_failed_context() {
    let failed = vec![item("restarts", Status::Error, None)];
    assert_eq!(
        decide(&norm("X", "critical", "demo-dev", "firing"), &failed).verdict,
        Verdict::Important
    );
    assert_eq!(
        decide(&norm("X", "critical", "demo-dev", "resolved"), &[]).verdict,
        Verdict::Important
    );
}

#[test]
fn resolved_warning_is_logged_not_important() {
    assert_eq!(
        decide(&norm("X", "warning", "demo-prod", "resolved"), &[]).reasons[0],
        "resolved"
    );
}

#[test]
fn healthy_proven_context_is_not_important_with_reasons() {
    let d = decide(
        &norm("X", "warning", "demo-prod", "firing"),
        &healthy_items(),
    );
    assert_eq!(d.verdict, Verdict::NotImportant);
    assert!(d.reasons.contains(&"context_healthy".to_string()) && d.missing.is_empty());
}

#[test]
fn environment_never_changes_the_verdict() {
    for ns in [
        "demo-prod",
        "demo-dev",
        "demo-sandbox",
        "demo-dummy",
        "demo-other",
    ] {
        let signal = with(healthy_items(), "restarts", Status::Ok, Some(4.0));
        assert_eq!(
            decide(&norm("X", "warning", ns, "firing"), &signal).verdict,
            Verdict::Important,
            "{ns}"
        );
        assert_eq!(
            decide(&norm("X", "warning", ns, "firing"), &[]).verdict,
            Verdict::NeedsReview,
            "{ns}"
        );
    }
}

#[test]
fn error_empty_skipped_and_missing_context_need_review() {
    for status in [Status::Error, Status::Empty, Status::Skipped] {
        let d = decide(
            &norm("X", "warning", "demo-prod", "firing"),
            &with(healthy_items(), "restarts", status, None),
        );
        assert_eq!(d.verdict, Verdict::NeedsReview, "{status:?}");
        assert!(!d.missing.is_empty());
    }
}

#[test]
fn unknown_severity_needs_review() {
    assert_eq!(
        decide(&norm("X", "weird", "demo-prod", "firing"), &healthy_items()).verdict,
        Verdict::NeedsReview
    );
}

#[test]
fn contradictory_evidence_needs_review() {
    let items = with(
        with(healthy_items(), "restarts", Status::Ok, Some(3.0)),
        "still_firing",
        Status::Ok,
        Some(0.0),
    );
    let d = decide(&norm("X", "warning", "demo-prod", "firing"), &items);
    assert_eq!(
        (d.verdict, d.reasons[0].as_str()),
        (Verdict::NeedsReview, "contradictory_evidence")
    );
}

#[test]
fn unattributed_edge_5xx_blocks_dismissal_and_correlates_with_local_signal() {
    let edge = with(healthy_items(), "edge_5xx", Status::Ok, Some(30.0));
    let d = decide(&norm("X", "warning", "demo-prod", "firing"), &edge);
    assert_eq!(
        (d.verdict, d.reasons[0].as_str()),
        (Verdict::NeedsReview, "unattributed_edge_5xx")
    );
    let both = with(edge, "restarts", Status::Ok, Some(2.0));
    let d = decide(&norm("X", "warning", "demo-prod", "firing"), &both);
    assert!(
        d.verdict == Verdict::Important
            && d.reasons
                .iter()
                .any(|r| r.starts_with("edge_5xx_correlated_with:pod_restarts"))
    );
}

#[test]
fn missing_edge_volume_is_flagged_for_low_traffic_review() {
    let items = with(healthy_items(), "edge_volume", Status::Empty, None);
    let d = decide(&norm("X", "warning", "demo-prod", "firing"), &items);
    assert!(d
        .reasons
        .contains(&"advisory_no_edge_traffic_evidence".to_string()));
}

#[test]
fn missing_readiness_cannot_be_healthy() {
    let d = decide(
        &norm("Demo", "warning", "demo", "firing"),
        &with(healthy_items(), "not_ready", Status::Error, None),
    );
    assert_eq!(d.verdict, Verdict::NeedsReview);
}
