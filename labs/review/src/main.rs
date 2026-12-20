//! Offline wiring exercise. The deterministic double never inspects the diff.
use jaak_rig_audit::{AuditSink, FileJournal, SystemClock};
use jaak_rig_core::profile::LoadedProfile;
use rig_core::{operation::Completion, test_utils::MockCompletionModel, DynModel};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

#[derive(Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum Finding {
    DivisionByZero,
    NoFinding,
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Review {
    finding: Finding,
}

fn review(
    model: DynModel<Completion>,
    journal: Arc<FileJournal>,
) -> Result<Review, Box<dyn std::error::Error>> {
    let profile = LoadedProfile::load("perfil")?;
    if !profile.instructions_valid()
        || !profile.profile.tools.is_empty()
        || profile.profile.connectors.as_deref() != Some(&[])
    {
        return Err("review profile must have verified instructions and no tools".into());
    }
    let system = format!(
        "{}\n{}",
        profile.soul_text,
        profile.instructions_text.ok_or("missing instructions")?
    );
    let task = json!({"task":"review_diff", "diff":include_str!("../cambio.diff")});
    let raw = jaak_rig_runtime::run_turn(
        journal.clone(),
        "review-demo",
        &profile.profile.soul.sha256,
        &system,
        task.to_string(),
        model,
    )?;
    let answer: Review = serde_json::from_str(&raw)?;
    journal.record(
        "review_accepted",
        &json!({"source":"fixture","finding":answer.finding}),
    )?;
    Ok(answer)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args_os()
        .nth(1)
        .ok_or("supply a new journal path")?;
    std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&path)?;
    let journal = Arc::new(FileJournal::open(path, Arc::new(SystemClock))?);
    let model = MockCompletionModel::text(r#"{"finding":"division_by_zero"}"#).erase();
    let answer = review(model, journal)?;
    println!("{}", json!({"simulated":true,"review":answer}));
    Ok(())
}
