use jaak_rig_audit::{FaultyJournal, ManualClock, MemoryJournal};
use rig_core::test_utils::MockCompletionModel;
use std::sync::Arc;

fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(1))
}

#[test]
fn records_a_single_successful_turn() {
    let journal = Arc::new(MemoryJournal::new(clock()));
    let model = MockCompletionModel::text("hello").erase();
    let output =
        jaak_rig_runtime::run_turn(journal.clone(), "k", "soul", "sys", "prompt".into(), model)
            .unwrap();
    assert_eq!(output, "hello");
    let kinds: Vec<_> = journal.entries().into_iter().map(|e| e.kind).collect();
    assert_eq!(kinds, ["rig_start", "rig_completion", "rig_settled"]);
}

#[test]
fn fails_closed_when_start_audit_fails() {
    let journal = Arc::new(FaultyJournal::new(clock()));
    journal.fail_on_kind(Some("rig_start"));
    let model = MockCompletionModel::text("hello").erase();
    let result = jaak_rig_runtime::run_turn(journal, "k", "soul", "sys", "prompt".into(), model);
    assert!(result.is_err());
}

#[test]
fn rejects_output_over_the_byte_limit() {
    let journal = Arc::new(MemoryJournal::new(clock()));
    let model = MockCompletionModel::text("x".repeat(8193)).erase();
    let result =
        jaak_rig_runtime::run_turn(journal.clone(), "k", "soul", "sys", "prompt".into(), model);
    assert_eq!(result.unwrap_err(), "response exceeds 8192 bytes");
    assert_eq!(journal.entries().last().unwrap().kind, "rig_settled");
}

#[test]
fn rejects_nested_runtime_before_model_call() {
    let journal = Arc::new(MemoryJournal::new(clock()));
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let _guard = rt.enter();
    let model = MockCompletionModel::text("hello").erase();
    let result =
        jaak_rig_runtime::run_turn(journal.clone(), "k", "soul", "sys", "prompt".into(), model);
    assert!(result.unwrap_err().contains("blocking thread"));
    assert!(journal.entries().is_empty());
}

#[test]
fn accepts_exact_byte_limit_without_logging_text() {
    let journal = Arc::new(MemoryJournal::new(clock()));
    let text = "é".repeat(4096);
    let model = MockCompletionModel::text(&text).erase();
    let result = jaak_rig_runtime::run_turn(
        journal.clone(),
        "k",
        "soul",
        "private-system",
        "private-data".into(),
        model,
    );
    assert_eq!(result.unwrap(), text);
    let serialized = serde_json::to_string(&journal.entries()).unwrap();
    assert!(!serialized.contains("private-") && !serialized.contains("é"));
}
