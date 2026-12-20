//! Real Rig wire encoding and decoding on a recording transport. No sockets.
#![cfg(feature = "proxy")]
mod common;
use common::*;
use jaak_rig_core::{
    audit::{FaultyJournal, ManualClock},
    memory::NotesProvider,
    profile::LoadedProfile,
};
use jaak_rig_examples::{handoff::UnconfiguredDecisor, service::Triage, webhook::Receiver};
use rig_http::{http_client::DynHttpClient, test_utils::RecordingHttpClient};
use serde_json::{json, Value};
use std::sync::Arc;

fn exercise(
    folder: &str,
    answer: Value,
    fail: Option<&str>,
) -> (u16, RecordingHttpClient, Arc<FaultyJournal>) {
    let fake=RecordingHttpClient::new(json!({
   "id":"demo","object":"chat.completion","created":1,"model":"fixture-model",
   "choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":answer.to_string()}}],
   "usage":{"prompt_tokens":12,"completion_tokens":5,"total_tokens":17}
 }).to_string());
    let p = LoadedProfile::load(folder).unwrap();
    let notes = NotesProvider::new(&p.dir, &p.profile.memory);
    let clock = Arc::new(ManualClock::new(42));
    let log = Arc::new(FaultyJournal::new(clock.clone()));
    log.fail_on_kind(fail);
    let t = Triage::new(
        log.clone(),
        FakeReader::healthy(),
        Arc::new(UnconfiguredDecisor),
        p,
        clock,
        Default::default(),
    )
    .with_notes(notes)
    .with_proxy(DynHttpClient::new(fake.clone()));
    let r = Receiver::new(Arc::new(t), TOKEN);
    let status = r
        .handle(
            Some("Bearer fictional-token"),
            &body(vec![alert("Demo", "critical", "demo", "firing", "proxy")]),
        )
        .status;
    (status, fake, log)
}

#[test]
fn rig_sends_profile_documents_and_no_tools_or_private_notes() {
    for (folder, output) in [
        (
            "triage",
            json!({"verdict":"important","reasons":["critical_severity"],"missing":[]}),
        ),
        ("observer", json!({"finding":"observed"})),
    ] {
        let (status, fake, log) = exercise(folder, output, None);
        let requests = fake.requests();
        assert_eq!(requests.len(), 1);
        let req = &requests[0];
        assert!(req.uri.ends_with("/v1/chat/completions"));
        assert!(!req.headers.contains_key("authorization"));
        let body: Value = serde_json::from_slice(&req.body).unwrap();
        assert_eq!(body["model"], "fixture-model");
        let content = &body["messages"][0]["content"];
        let system = content
            .as_str()
            .or_else(|| content[0]["text"].as_str())
            .expect("system text");
        for doc in ["SOUL.md", "AGENTS.md"] {
            let text = std::fs::read_to_string(format!("{folder}/{doc}")).unwrap();
            assert_eq!(system.matches(text.trim()).count(), 1);
        }
        assert!(!body.to_string().contains("Look for restart evidence"));
        assert!(!body.to_string().contains("fictional-token"));
        assert_eq!(
            status,
            200,
            "{:?}",
            log.entries().iter().map(|e| &e.kind).collect::<Vec<_>>()
        );
        let entries = log.entries();
        assert!(entries
            .iter()
            .any(|e| e.kind == "proxy_response" && e.data["status"] == 200));
        assert_eq!(entries.last().unwrap().kind, "ack_ready");
    }
}

#[test]
fn proxy_never_falls_back_to_rules_on_unsafe_answers_or_failed_audit() {
    for (answer, fail) in [
        (
            json!({"verdict":"not_important","reasons":["healthy"],"missing":[]}),
            None,
        ),
        (
            json!({"verdict":"important","reasons":["arbitrary-text"],"missing":[]}),
            None,
        ),
        (
            json!({"verdict":"important","reasons":["critical_severity"],"missing":[]}),
            Some("proxy_request_body"),
        ),
        (
            json!({"verdict":"important","reasons":["critical_severity"],"missing":[]}),
            Some("proxy_response"),
        ),
    ] {
        let (status, fake, log) = exercise("triage", answer, fail);
        assert_eq!(status, 503);
        assert_eq!(
            fake.requests().len(),
            usize::from(fail != Some("proxy_request_body"))
        );
        assert!(!log
            .entries()
            .iter()
            .any(|e| matches!(e.kind.as_str(), "completed" | "ack_ready" | "decision")));
    }
}
