use std::sync::Arc;

use jaak_rig_audit::*;
use serde_json::json;

fn open(path: &std::path::Path) -> Result<FileJournal, AuditError> {
    FileJournal::open(path, Arc::new(ManualClock::new(1_000)))
}

#[test]
fn chain_verifies_and_resumes_after_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.jsonl");
    open(&path)
        .unwrap()
        .record("received", &json!({"n": 1}))
        .unwrap();
    let second = open(&path)
        .unwrap()
        .record("decision", &json!({"n": 2}))
        .unwrap();
    assert_eq!(second.seq, 2);
    assert_eq!(verify_chain(&path), Ok(2));
}

#[test]
fn tampering_is_detected_at_the_right_seq_and_open_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.jsonl");
    let journal = open(&path).unwrap();
    for n in 0..3 {
        journal.record("k", &json!({"n": n})).unwrap();
    }
    let text = std::fs::read_to_string(&path)
        .unwrap()
        .replacen("\"n\":1", "\"n\":9", 1);
    std::fs::write(&path, text).unwrap();
    drop(journal);
    assert_eq!(
        verify_chain(&path),
        Err(AuditError::Corrupt("seq 2".into()))
    );
    assert!(matches!(open(&path), Err(AuditError::Corrupt(_))));
}

#[test]
fn torn_tail_is_refused_on_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.jsonl");
    open(&path).unwrap().record("k", &json!({})).unwrap();
    let mut text = std::fs::read_to_string(&path).unwrap();
    text.push_str("{\"seq\":2,\"ts_ms\"");
    std::fs::write(&path, text).unwrap();
    assert!(matches!(open(&path), Err(AuditError::Corrupt(_))));
}

#[test]
fn missing_parent_directory_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(
        open(&dir.path().join("nope").join("a.jsonl")),
        Err(AuditError::Io(_))
    ));
}

#[test]
fn write_failure_poisons_the_journal_until_reopened() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.jsonl");
    let journal = open(&path).unwrap();
    journal.record("k", &json!({})).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert!(matches!(
        journal.record("k", &json!({})),
        Err(AuditError::Io(_))
    ));
    assert_eq!(journal.record("k", &json!({})), Err(AuditError::Poisoned));
}

#[test]
fn faulty_journal_records_nothing_while_failing_and_recovers() {
    let faulty = FaultyJournal::new(Arc::new(ManualClock::new(5)));
    faulty.fail_next(2);
    assert!(faulty.record("k", &json!({})).is_err());
    assert!(faulty.record("k", &json!({})).is_err());
    assert!(faulty.entries().is_empty());
    assert_eq!(faulty.record("k", &json!({})).unwrap().seq, 1);
    faulty.set_failing(true);
    assert!(faulty.record("k", &json!({})).is_err());
}
