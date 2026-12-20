mod common;
use std::sync::{Arc, Mutex};

use common::*;
use jaak_rig_core::audit::{
    read_entries, verify_chain, AuditSink, Clock, FileJournal, ManualClock,
};
use jaak_rig_examples::handoff::UnconfiguredDecisor;
use jaak_rig_examples::model::Status;
use jaak_rig_examples::service::{Triage, TriageConfig};
use jaak_rig_examples::webhook::{Receiver, MAX_BODY_BYTES};

fn warn(fp: &str) -> Vec<u8> {
    body(vec![alert(
        "DemoLatency",
        "warning",
        "demo-prod",
        "firing",
        fp,
    )])
}

fn call(rig: &Rig, payload: &[u8]) -> (u16, serde_json::Value) {
    let r = rig.receiver.handle(Some("Bearer fictional-token"), payload);
    (r.status, r.body)
}

#[test]
fn authentication_is_required_and_fails_closed() {
    let rig = rig();
    assert_eq!(rig.receiver.handle(None, &warn("a")).status, 401);
    assert_eq!(
        rig.receiver.handle(Some("Bearer wrong"), &warn("a")).status,
        401
    );
    assert_eq!(
        rig.receiver
            .handle(Some("fictional-token"), &warn("a"))
            .status,
        401,
        "scheme required"
    );
    assert!(rig.reader.calls.lock().unwrap().len() <= 8);
    let unconfigured = Receiver::new(rig.triage.clone(), "");
    assert_eq!(unconfigured.handle(Some(""), &warn("b")).status, 503);
}

#[test]
fn bad_tokens_trigger_no_context_queries() {
    let rig = rig();
    rig.receiver.handle(Some("Bearer wrong"), &warn("a"));
    assert!(rig.reader.calls.lock().unwrap().is_empty());
}

#[test]
fn oversized_invalid_and_non_alert_bodies_are_rejected_with_4xx() {
    let rig = rig();
    assert_eq!(call(&rig, &vec![b'x'; MAX_BODY_BYTES + 1]).0, 413);
    assert_eq!(call(&rig, b"{not json").0, 400);
    assert_eq!(call(&rig, b"{\"alerts\": []}").0, 400);
    assert_eq!(call(&rig, b"[1]").0, 400);
    assert!(kinds(&rig).iter().all(|k| k == "rejected"));
}

#[test]
fn ack_happens_only_after_every_step_is_durably_audited_in_order() {
    let rig = rig();
    assert_eq!(call(&rig, &warn("a")).0, 200);
    let k = kinds(&rig);
    assert_eq!(k.first().map(String::as_str), Some("received"));
    assert_eq!(k.last().map(String::as_str), Some("ack_ready"));
    for expected in ["alert", "query", "decision"] {
        assert!(k.contains(&expected.to_string()), "{expected}");
    }
    assert_eq!(k.iter().filter(|x| *x == "query").count(), 8);
}

#[test]
fn audit_failure_before_ack_returns_503_and_the_retry_is_processed_not_dropped() {
    let rig = rig();
    rig.audit.set_failing(true);
    assert_eq!(call(&rig, &warn("a")).0, 503);
    assert!(
        rig.reader.calls.lock().unwrap().is_empty(),
        "nothing is processed without a durable record"
    );
    rig.audit.set_failing(false);
    let (status, body) = call(&rig, &warn("a"));
    assert_eq!(status, 200);
    assert_ne!(body["results"][0]["verdict"], "deduplicated");
}

#[test]
fn audit_failure_mid_pipeline_leaves_the_alert_retryable() {
    for failing_kind in [
        "alert",
        "query_started",
        "query",
        "decision",
        "handoff_requested",
        "handoff",
        "completed",
    ] {
        let rig = rig();
        rig.reader.fail_all();
        rig.audit.fail_on_kind(Some(failing_kind));
        assert_eq!(call(&rig, &warn("a")).0, 503, "{failing_kind}");
        rig.audit.fail_on_kind(None);
        let (status, body) = call(&rig, &warn("a"));
        assert_eq!(status, 200, "{failing_kind}");
        assert_ne!(
            body["results"][0]["verdict"], "deduplicated",
            "retry after a {failing_kind} failure must be re-processed"
        );
        assert_eq!(kinds(&rig).iter().filter(|k| *k == "completed").count(), 1);
    }
}

#[test]
fn duplicate_after_success_is_deduplicated_audited_and_not_requeried() {
    let rig = rig();
    call(&rig, &warn("a"));
    let calls = rig.reader.calls.lock().unwrap().len();
    let (status, body) = call(&rig, &warn("a"));
    assert_eq!(
        (status, body["results"][0]["verdict"].as_str()),
        (200, Some("deduplicated"))
    );
    assert_eq!(rig.reader.calls.lock().unwrap().len(), calls);
    assert!(kinds(&rig).contains(&"deduplicated".to_string()));
}

#[test]
fn dedup_expires_after_the_ttl() {
    let rig = rig();
    call(&rig, &warn("a"));
    rig.clock.set(1_000_000 + 300_001);
    assert_ne!(
        call(&rig, &warn("a")).1["results"][0]["verdict"],
        "deduplicated"
    );
}

#[test]
fn resolved_is_a_distinct_event_from_firing() {
    let rig = rig();
    call(&rig, &warn("a"));
    let resolved = body(vec![alert(
        "DemoLatency",
        "warning",
        "demo-prod",
        "resolved",
        "a",
    )]);
    let (status, body) = call(&rig, &resolved);
    assert_eq!(status, 200);
    assert_eq!(body["results"][0]["reasons"][0], "resolved");
}

#[test]
fn resolved_critical_is_important_and_pending_handoff() {
    let rig = rig();
    let (_, body) = call(
        &rig,
        &body(vec![alert(
            "DemoDown", "critical", "demo-dev", "resolved", "c",
        )]),
    );
    assert_eq!(
        (
            body["results"][0]["verdict"].as_str(),
            body["results"][0]["handoff"].as_str()
        ),
        (Some("important"), Some("pending_no_destination"))
    );
}

#[test]
fn unconfigured_decider_leaves_important_and_uncertain_pending_without_sending() {
    let rig = rig();
    rig.reader.fail_all();
    let (_, body) = call(&rig, &warn("a"));
    assert_eq!(body["results"][0]["verdict"], "needs_review");
    assert_eq!(body["results"][0]["handoff"], "pending_no_destination");
}

#[test]
fn not_important_is_recorded_for_review() {
    let rig = rig();
    call(&rig, &warn("a"));
    let decision = rig
        .audit
        .entries()
        .into_iter()
        .find(|e| e.kind == "decision")
        .unwrap();
    assert_eq!(decision.data["decision"]["verdict"], "not_important");
    assert_eq!(decision.data["review"], "logged_for_review");
}

#[test]
fn decider_failure_is_a_retry_not_a_completion() {
    let decisor = Arc::new(ScriptedDecisor {
        fail: Mutex::new(true),
        delivered: Mutex::new(vec![]),
    });
    let rig = rig_with(decisor.clone(), TriageConfig::default());
    let critical = body(vec![alert(
        "DemoDown",
        "critical",
        "demo-prod",
        "firing",
        "c",
    )]);
    assert_eq!(call(&rig, &critical).0, 503);
    *decisor.fail.lock().unwrap() = false;
    assert_eq!(call(&rig, &critical).0, 200);
    assert_eq!(decisor.delivered.lock().unwrap().len(), 1);
}

#[test]
fn alerts_beyond_the_payload_cap_are_handed_off_not_dropped() {
    let rig = rig_with(
        Arc::new(UnconfiguredDecisor),
        TriageConfig {
            max_alerts: 2,
            ..TriageConfig::default()
        },
    );
    let alerts = (0..5)
        .map(|i| {
            alert(
                "DemoLatency",
                "warning",
                "demo-prod",
                "firing",
                &format!("fp{i}"),
            )
        })
        .collect();
    let (status, body) = call(&rig, &body(alerts));
    let overflow = body["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["reasons"][0] == "overflow_not_analyzed")
        .count();
    assert_eq!((status, overflow), (200, 3));
}

#[test]
fn per_alert_query_budget_comes_from_the_profile_gate() {
    let mut p = profile();
    p.profile
        .tools
        .iter_mut()
        .find(|t| t.name == "prometheus_query")
        .unwrap()
        .max_calls = 1;
    let clock = Arc::new(ManualClock::new(1));
    let audit = Arc::new(jaak_rig_core::audit::MemoryJournal::new(clock.clone()));
    let reader = FakeReader::healthy();
    let triage = Triage::new(
        audit.clone(),
        reader.clone(),
        Arc::new(UnconfiguredDecisor),
        p,
        clock,
        TriageConfig::default(),
    );
    let alert = norm("DemoLatency", "warning", "demo-prod", "firing");
    triage.process(&alert, 0);
    let denied = audit
        .entries()
        .iter()
        .filter(|e| {
            e.data
                .pointer("/item/detail")
                .and_then(|d| d.as_str())
                .is_some_and(|d| d.starts_with("gate_denied"))
        })
        .count();
    assert!(denied >= 1);
}

#[test]
fn reader_gaps_are_audited_as_skipped_or_error_never_hidden() {
    let rig = rig();
    rig.reader.set("loki_unused", Status::Ok, None);
    rig.reader.fail_all();
    call(&rig, &warn("a"));
    let errors = rig
        .audit
        .entries()
        .iter()
        .filter(|e| e.kind == "query" && e.data["item"]["status"] == "error")
        .count();
    assert!(errors >= 6);
}

#[test]
fn durable_journal_restores_dedup_after_restart_and_chain_stays_valid() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("triage.jsonl");
    let build = |restore: bool| {
        let clock = Arc::new(ManualClock::new(5_000));
        let audit: Arc<dyn AuditSink> = Arc::new(FileJournal::open(&path, clock.clone()).unwrap());
        let triage = Arc::new(Triage::new(
            audit.clone(),
            FakeReader::healthy(),
            Arc::new(UnconfiguredDecisor),
            profile(),
            clock as Arc<dyn Clock>,
            TriageConfig::default(),
        ));
        if restore {
            triage.ledger.restore(&read_entries(&path).unwrap());
        }
        Receiver::new(triage, TOKEN)
    };
    assert_eq!(
        build(false)
            .handle(Some("Bearer fictional-token"), &warn("a"))
            .status,
        200
    );
    let restored = build(true)
        .handle(Some("Bearer fictional-token"), &warn("a"))
        .body;
    assert_eq!(restored["results"][0]["verdict"], "deduplicated");
    let forgotten = build(false)
        .handle(Some("Bearer fictional-token"), &warn("a"))
        .body;
    assert_ne!(
        forgotten["results"][0]["verdict"], "deduplicated",
        "without restore a restart reprocesses: at-least-once, never lost"
    );
    assert!(verify_chain(&path).unwrap() > 10);
}

#[test]
fn concurrent_duplicate_in_flight_is_told_to_retry() {
    use jaak_rig_examples::dedup::{Begin, Ledger};
    let ledger = Ledger::new(1000);
    assert_eq!(ledger.begin("k", 0), Begin::Started);
    assert_eq!(ledger.begin("k", 0), Begin::InFlight);
    ledger.abort("k");
    assert_eq!(ledger.begin("k", 0), Begin::Started);
}
