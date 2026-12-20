mod common;
use common::*;
use jaak_rig_examples::model::Verdict;
use jaak_rig_examples::rules::decide;
use serde_json::json;

const AUTH: Option<&str> = Some("Bearer fictional-token");

#[test]
fn strict_auth_and_batch_limits_before_work() {
    let r = rig();
    let a = alert("Demo", "warning", "demo", "firing", "a");
    assert_eq!(
        r.receiver
            .handle(Some(TOKEN), &body(vec![a.clone()]))
            .status,
        401
    );
    assert_eq!(r.receiver.handle(AUTH, &body(vec![json!({})])).status, 400);
    assert_eq!(r.receiver.handle(AUTH, &body(vec![a; 101])).status, 413);
    assert!(r.reader.calls.lock().unwrap().is_empty());
}

#[test]
fn secrets_stay_out_of_replay_audit_and_reply() {
    let r = rig();
    let mut a = alert("Demo", "critical", "demo", "firing", "canary-1");
    a["labels"]["api_key"] = json!("canary-2");
    a["annotations"]["summary"] = json!("canary-3");
    a["labels"]["pod"] = json!("password=canary-4");
    let response = r.receiver.handle(AUTH, &body(vec![a]));
    assert_eq!(response.status, 200);
    let log = serde_json::to_string(&r.audit.entries()).unwrap();
    assert!(!log.contains("canary") && !response.body.to_string().contains("canary"));
    let records = r.audit.entries();
    assert_eq!(records[0].data["pending"].as_array().unwrap().len(), 1);
    let d = records.iter().find(|e| e.kind == "decision").unwrap();
    assert!(d.data["allowed"]
        .as_array()
        .unwrap()
        .contains(&json!("prometheus_query")));
    assert!(d.data["denied"]
        .as_array()
        .unwrap()
        .contains(&json!("restart")));
}

#[test]
fn never_downgrade_critical_or_suppress_escalation() {
    assert_eq!(
        decide(&norm("Watchdog", "critical", "demo", "firing"), &[]).verdict,
        Verdict::Important
    );
    let r = rig();
    for severity in ["warning", "critical"] {
        let response = r.receiver.handle(
            AUTH,
            &body(vec![alert("Demo", severity, "demo", "firing", "x")]),
        );
        assert_ne!(response.body["results"][0]["verdict"], "deduplicated");
    }
    assert_eq!(
        decide(
            &norm("Demo", "warning", "demo", "firing"),
            &[item(
                "restarts",
                jaak_rig_examples::model::Status::Ok,
                Some(0.)
            )]
        )
        .verdict,
        Verdict::NeedsReview
    );
}

#[test]
fn profiles_have_separate_background_and_capabilities() {
    use jaak_rig_core::{gate::ToolGate, memory::NotesProvider, profile::LoadedProfile};
    let triage = profile();
    let observer = LoadedProfile::load("observer").unwrap();
    assert_ne!(triage.soul_text, observer.soul_text);
    for p in [&triage, &observer] {
        let notes = NotesProvider::new(&p.dir, &p.profile.memory)
            .search("Demo")
            .unwrap();
        for root in ["context/", "notes/", "obsidian/"] {
            assert!(notes
                .iter()
                .any(|n| n.rel_path.starts_with(root) && n.excerpt.contains(&p.profile.id)));
        }
        let gate = ToolGate::new(&p.profile);
        assert_eq!(
            gate.authorize("loki_query").is_ok(),
            p.profile.id == "triage"
        );
        assert!(gate.authorize("restart").is_err());
    }
}

#[test]
fn last_audit_failure_prevents_ack_without_doubling_work() {
    let r = rig();
    let data = body(vec![alert("Demo", "critical", "demo", "firing", "a")]);
    r.audit.fail_on_kind(Some("ack_ready"));
    assert_eq!(r.receiver.handle(AUTH, &data).status, 503);
    r.audit.fail_on_kind(None);
    assert_eq!(
        r.receiver.handle(AUTH, &data).body["results"][0]["verdict"],
        "deduplicated"
    );
    assert_eq!(kinds(&r).iter().filter(|&k| k == "completed").count(), 1);
}

#[test]
fn same_fingerprint_different_scope_and_grafana_org_are_distinct() {
    let r = rig();
    for (org, scope) in [(1, "demo"), (2, "demo"), (2, "demo-2")] {
        let a = alert("Demo", "warning", scope, "firing", "same");
        let payload = json!({"orgId":org,"alerts":[a]}).to_string();
        let reply = r.receiver.handle(AUTH, payload.as_bytes());
        assert_eq!(reply.status, 200);
        assert_ne!(reply.body["results"][0]["verdict"], "deduplicated");
    }
}

#[test]
fn credentials_in_query_identifiers_are_never_replayed() {
    let r = rig();
    let mut a = alert("Demo", "warning", "demo", "firing", "a");
    a["labels"]["app"] = json!("token:canary");
    a["labels"]["pod"] = json!("fictional-token");
    let reply = r.receiver.handle(AUTH, &body(vec![a]));
    assert!(matches!(reply.status, 200 | 400));
    let log = serde_json::to_string(&r.audit.entries()).unwrap();
    assert!(!log.contains("canary") && !log.contains("fictional-token"));
}

#[test]
fn handoff_for_review_contains_evidence_and_read_only_policy() {
    let r = rig();
    let data = body(vec![alert("Demo", "critical", "demo", "firing", "a")]);
    assert_eq!(r.receiver.handle(AUTH, &data).status, 200);
    let request = r
        .audit
        .entries()
        .into_iter()
        .find(|e| e.kind == "handoff_requested")
        .unwrap();
    assert_eq!(request.data["default"], "deny");
    assert_eq!(request.data["verdict"], "important");
    assert!(request.data["denied"]
        .as_array()
        .unwrap()
        .contains(&json!("delete")));
    assert!(request.data["allowed"]
        .as_array()
        .unwrap()
        .contains(&json!("prometheus_query")));
    assert_eq!(request.data["evidence"].as_array().unwrap().len(), 8);
}
