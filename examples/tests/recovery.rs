mod common;
use common::*;
use jaak_rig_core::audit::{read_entries, verify_chain, AuditSink, FileJournal, ManualClock};
use jaak_rig_examples::{
    handoff::UnconfiguredDecisor,
    service::{Triage, TriageConfig},
    webhook::Receiver,
};
use serde_json::json;
use std::sync::Arc;
const AUTH: Option<&str> = Some("Bearer fictional-token");

#[test]
fn interrupted_batch_resumes_only_unfinished_work() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("events");
    let clock = Arc::new(ManualClock::new(1234));
    let reader = FakeReader::healthy();
    let build = || {
        let audit = Arc::new(FileJournal::open(&path, clock.clone()).unwrap());
        let t = Arc::new(Triage::new(
            audit,
            reader.clone(),
            Arc::new(UnconfiguredDecisor),
            profile(),
            clock.clone(),
            TriageConfig::default(),
        ));
        Receiver::recover(t, TOKEN, &read_entries(&path).unwrap()).unwrap()
    };
    let payload = body(vec![
        alert("First", "warning", "demo", "firing", "a"),
        alert("Second", "critical", "demo", "firing", "b"),
    ]);
    if let Some(child_path) = std::env::var_os("RIG_DEMO_TEST_CHILD_JOURNAL") {
        struct Crash(Arc<FileJournal>);
        impl AuditSink for Crash {
            fn record(
                &self,
                kind: &str,
                data: &serde_json::Value,
            ) -> Result<jaak_rig_core::audit::JournalEntry, jaak_rig_core::audit::AuditError>
            {
                let entry = self.0.record(kind, data)?;
                if kind == "alert" && data["name"] == "Second" {
                    std::process::exit(73);
                }
                Ok(entry)
            }
        }
        let audit = Arc::new(Crash(Arc::new(
            FileJournal::open(child_path, clock.clone()).unwrap(),
        )));
        let t = Arc::new(Triage::new(
            audit,
            FakeReader::healthy(),
            Arc::new(UnconfiguredDecisor),
            profile(),
            clock.clone(),
            TriageConfig::default(),
        ));
        Receiver::new(t, TOKEN).handle(AUTH, &payload);
        panic!("crash point not reached");
    }
    let exit = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "interrupted_batch_resumes_only_unfinished_work"])
        .env("RIG_DEMO_TEST_CHILD_JOURNAL", &path)
        .status()
        .unwrap();
    assert_eq!(exit.code(), Some(73));
    assert_eq!(
        read_entries(&path)
            .unwrap()
            .iter()
            .filter(|e| e.kind == "completed")
            .count(),
        1
    );
    let r = build();
    assert_eq!(r.retry_pending().unwrap(), 1);
    assert_eq!(r.retry_pending().unwrap(), 0);
    assert_eq!(reader.calls.lock().unwrap().len(), 7);
    assert_eq!(
        r.handle(AUTH, &payload).body["results"][1]["verdict"],
        json!("deduplicated")
    );
    drop(r);
    assert_eq!(build().retry_pending().unwrap(), 0);
    assert_eq!(
        read_entries(&path)
            .unwrap()
            .iter()
            .filter(|e| e.kind == "completed")
            .count(),
        2
    );
    let results = read_entries(&path)
        .unwrap()
        .into_iter()
        .filter(|e| e.kind == "rig_result")
        .collect::<Vec<_>>();
    assert_eq!(results.len(), 2);
    assert_ne!(results[0].data["key"], results[1].data["key"]);
    assert_eq!(results[1].data["verdict"], "important");
    verify_chain(&path).unwrap();
}

#[test]
fn retry_across_post_delivery_audit_failure_has_one_effect() {
    let decisor = Arc::new(ScriptedDecisor {
        fail: false.into(),
        delivered: Vec::new().into(),
    });
    let r = rig_with(decisor.clone(), TriageConfig::default());
    r.audit.fail_on_kind(Some("handoff"));
    let payload = body(vec![alert("Demo", "critical", "demo", "firing", "demo")]);
    assert_eq!(r.receiver.handle(AUTH, &payload).status, 503);
    r.audit.fail_on_kind(None);
    assert_eq!(r.receiver.retry_pending().unwrap(), 1);
    assert_eq!(decisor.delivered.lock().unwrap().len(), 1);
}
#[test]
fn changed_policy_same_id_cannot_resume() {
    let r = rig();
    r.audit.fail_on_kind(Some("alert"));
    assert_eq!(
        r.receiver
            .handle(
                AUTH,
                &body(vec![alert("Demo", "critical", "demo", "firing", "demo")])
            )
            .status,
        503
    );
    let mut p = profile();
    p.profile.tools[0].max_calls = 1;
    let t = Arc::new(Triage::new(
        r.audit.clone(),
        r.reader,
        Arc::new(UnconfiguredDecisor),
        p,
        r.clock,
        TriageConfig::default(),
    ));
    assert!(Receiver::recover(t, TOKEN, &r.audit.entries()).is_err());
}
