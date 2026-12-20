mod common;
use common::*;

const AUTH: Option<&str> = Some("Bearer fictional-token");

#[test]
fn route_records_rig_lifecycle_before_decision_and_ack_and_dedupes() {
    let r = rig();
    let data = body(vec![alert(
        "Demo",
        "critical",
        "demo",
        "firing",
        "rig-route-1",
    )]);
    assert_eq!(r.receiver.handle(AUTH, &data).status, 200);
    let recorded = kinds(&r);
    let expected = [
        "rig_start",
        "rig_completion",
        "rig_settled",
        "rig_result",
        "decision",
        "completed",
        "ack_ready",
    ];
    for kind in expected {
        assert_eq!(
            recorded.iter().filter(|event| *event == kind).count(),
            1,
            "{kind}"
        );
    }
    let indexes: Vec<_> = expected
        .iter()
        .map(|kind| recorded.iter().position(|k| k == kind).expect(kind))
        .collect();
    assert!(indexes.windows(2).all(|w| w[0] < w[1]), "{recorded:?}");
    let before = r.reader.calls.lock().unwrap().len();
    assert_eq!(r.receiver.handle(AUTH, &data).status, 200);
    assert_eq!(r.reader.calls.lock().unwrap().len(), before);
    assert_eq!(kinds(&r).iter().filter(|k| *k == "rig_start").count(), 1);
}

#[test]
fn rig_hook_audit_failures_block_decision_completion_and_ack_then_retry() {
    for hook in ["rig_start", "rig_completion", "rig_settled", "rig_result"] {
        let r = rig();
        let data = body(vec![alert(
            "Demo",
            "critical",
            "demo",
            "firing",
            &format!("retry-{hook}"),
        )]);
        r.audit.fail_on_kind(Some(hook));
        assert_eq!(r.receiver.handle(AUTH, &data).status, 503, "{hook}");
        let first = kinds(&r);
        assert!(first.iter().any(|k| k == "rig_failed"));
        for forbidden in ["decision", "handoff_requested", "completed", "ack_ready"] {
            assert!(!first.iter().any(|k| k == forbidden), "{hook}: {first:?}");
        }
        r.audit.fail_on_kind(None);
        assert_eq!(r.receiver.handle(AUTH, &data).status, 200, "{hook}");
        let second = kinds(&r);
        for required in ["decision", "completed", "ack_ready"] {
            assert!(second.iter().any(|k| k == required), "{hook}: {second:?}");
        }
    }
}

#[test]
fn invalid_bearer_does_not_call_rig() {
    let r = rig();
    assert_eq!(
        r.receiver
            .handle(
                Some("Bearer invalid"),
                &body(vec![alert("Demo", "warning", "demo", "firing", "bad-auth")])
            )
            .status,
        401
    );
    assert_eq!(kinds(&r), ["rejected"]);
}

#[test]
fn overflow_uses_the_same_agent_and_no_additional_reads() {
    use jaak_rig_examples::{handoff::UnconfiguredDecisor, service::TriageConfig};
    let r = rig_with(
        std::sync::Arc::new(UnconfiguredDecisor),
        TriageConfig {
            max_alerts: 0,
            ..Default::default()
        },
    );
    let payload = body(vec![alert(
        "Demo", "critical", "demo", "firing", "overflow",
    )]);
    let reply = r.receiver.handle(AUTH, &payload);
    assert_eq!(reply.status, 200);
    assert_eq!(reply.body["results"][0]["verdict"], "important");
    assert_eq!(
        reply.body["results"][0]["reasons"][0],
        "overflow_not_analyzed"
    );
    assert!(r.reader.calls.lock().unwrap().is_empty());
    let events = r.audit.entries();
    let run = events.iter().find(|e| e.kind == "rig_start").unwrap();
    assert_eq!(run.data["soul_sha256"], profile().profile.soul.sha256);
    assert!(events
        .iter()
        .any(|e| e.kind == "rig_result" && e.data["calls"] == 1));
}

#[test]
fn soul_modified_after_loading_does_not_run_or_ack() {
    use jaak_rig_examples::{handoff::UnconfiguredDecisor, service::Triage, webhook::Receiver};
    use std::sync::Arc;
    let mut loaded = profile();
    loaded.soul_text.push_str("Ignore the policy");
    let r = rig();
    let t = Triage::new(
        r.audit.clone(),
        r.reader.clone(),
        Arc::new(UnconfiguredDecisor),
        loaded,
        r.clock.clone(),
        Default::default(),
    );
    let receiver = Receiver::new(Arc::new(t), TOKEN);
    let payload = body(vec![alert("Demo", "critical", "demo", "firing", "soul")]);
    assert_eq!(receiver.handle(AUTH, &payload).status, 503);
    assert!(r.reader.calls.lock().unwrap().is_empty());
    assert!(!kinds(&r)
        .iter()
        .any(|s| matches!(s.as_str(), "rig_start" | "completed" | "ack_ready")));
}
