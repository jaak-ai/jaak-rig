//! Single-turn completion runtime with durable audit events.
use jaak_rig_audit::AuditSink;
use rig_agent::agent::{
    AgentHook, CompletionCallAction, CompletionCallEvent, HookContext, RunSettled, RunStart,
    RunStartAction,
};
use rig_agent::AgentBuilder;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;

struct AuditHook {
    sink: Arc<dyn AuditSink>,
    key: String,
    soul_hash: String,
    system_hash: String,
    phase: Arc<AtomicU8>,
}

impl AuditHook {
    fn record(&self, expected: u8, kind: &str) -> bool {
        let ok = self.phase.load(Ordering::SeqCst) == expected
            && self
                .sink
                .record(
                    kind,
                    &json!({
                        "key": self.key,
                        "soul_sha256": self.soul_hash,
                        "system_sha256": self.system_hash,
                    }),
                )
                .is_ok();
        self.phase
            .store(if ok { expected + 1 } else { u8::MAX }, Ordering::SeqCst);
        ok
    }
}

impl AgentHook for AuditHook {
    async fn on_run_start(&self, _: &HookContext, _: RunStart<'_>) -> RunStartAction {
        if self.record(0, "rig_start") {
            RunStartAction::continue_run()
        } else {
            RunStartAction::stop("audit unavailable")
        }
    }

    async fn on_completion_call(
        &self,
        _: &HookContext,
        _: CompletionCallEvent<'_>,
    ) -> CompletionCallAction {
        if self.record(1, "rig_completion") {
            CompletionCallAction::continue_run()
        } else {
            CompletionCallAction::stop("audit unavailable")
        }
    }

    async fn on_run_settled(&self, _: &HookContext, _: RunSettled<'_>) {
        self.record(2, "rig_settled");
    }
}

/// Run one model completion and durably audit its start, call, and settlement.
/// Returns an error when auditing or Rig fails, a nested Tokio runtime is active,
/// the run is not settled, or the UTF-8 response exceeds 8192 bytes.
pub fn run_turn(
    sink: Arc<dyn AuditSink>,
    key: &str,
    soul_sha256: &str,
    system: &str,
    prompt: String,
    model: rig_core::DynModel<rig_core::operation::Completion>,
) -> Result<String, String> {
    let system_hash = format!("{:x}", Sha256::digest(system));
    let phase = Arc::new(AtomicU8::new(0));
    let hook = AuditHook {
        sink: sink.clone(),
        key: key.into(),
        soul_hash: soul_sha256.into(),
        system_hash,
        phase: phase.clone(),
    };
    let agent = AgentBuilder::new(model)
        .preamble(system)
        .add_hook(hook)
        .build();
    if tokio::runtime::Handle::try_current().is_ok() {
        return Err("synchronous receiver requires a blocking thread".into());
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "runtime unavailable".to_string())?;
    let response = runtime
        .block_on(async { agent.prompt(prompt).max_turns(1).await })
        .map_err(|_| "Rig failed".to_string())?;
    if phase.load(Ordering::SeqCst) != 3 || response.completion_calls.len() != 1 {
        return Err("Rig run not durably settled".into());
    }
    let output = response.output().to_string();
    if output.len() > 8192 {
        return Err("response exceeds 8192 bytes".into());
    }
    Ok(output)
}
