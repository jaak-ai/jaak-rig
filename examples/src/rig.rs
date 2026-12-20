//! Single-turn Rig runtime. The caller supplies the transport. Profiles can
//! select a task, never a provider endpoint or a tool implementation.
use crate::workflow::{Finding, Observation, Workflow};
use jaak_rig_core::profile::AgentProfile;
#[cfg(feature = "proxy")]
mod proxy;
use crate::model::{ContextItem, Decision, NormalizedAlert, Verdict};
use jaak_rig_core::audit::AuditSink;
use rig_core::completion::CompletionRequest;
use rig_core::driver::{Exchange, Model, Opening, Transport};
use rig_core::message::Message;
use rig_core::test_utils::{MockCompletionModel, MockFrame, MockScript};
use rig_core::ProviderError;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};

use std::sync::Arc;

#[derive(Default)]
pub(crate) enum Backend {
    #[default]
    Offline,
    #[cfg(feature = "proxy")]
    Proxy(rig_core::http_client::DynHttpClient),
}
impl Backend {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Offline => "offline_rules",
            #[cfg(feature = "proxy")]
            Self::Proxy(_) => proxy::ALIAS,
        }
    }
    fn model(
        &self,
        system_hash: String,
        _sink: Arc<dyn AuditSink>,
        _key: String,
    ) -> rig_core::DynModel<rig_core::operation::Completion> {
        match self {
            Self::Offline => {
                Model::new(MockScript::default(), OfflineRules { system_hash }).erase()
            }
            #[cfg(feature = "proxy")]
            Self::Proxy(client) => proxy::model(client.clone(), _sink, _key).erase(),
        }
    }
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Case {
    pub alert: NormalizedAlert,
    pub evidence: Vec<ContextItem>,
    pub overflow: bool,
    pub untrusted_background: Vec<String>,
}

#[derive(Debug, serde::Serialize)]
#[serde(untagged)]
pub(crate) enum Answer {
    Decision(Decision),
    Report(Observation),
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Prompt {
    workflow: Workflow,
    contract: String,
    case: Case,
}

fn baseline(case: &Case) -> Decision {
    if case.overflow {
        let verdict = if case.alert.severity == "critical" {
            Verdict::Important
        } else {
            Verdict::NeedsReview
        };
        let mut decision = Decision::new(verdict, &["overflow_not_analyzed"]);
        decision.missing.push("max_alerts_per_payload".into());
        return decision;
    }
    crate::rules::decide(&case.alert, &case.evidence)
}

#[derive(Clone)]
struct OfflineRules {
    system_hash: String,
}
impl OfflineRules {
    fn complete(&self, request: &CompletionRequest) -> Option<Answer> {
        let [system, prompt] = request.chat_history.as_slice() else {
            return None;
        };
        let Message::System { content } = system.as_ref() else {
            return None;
        };
        if format!("{:x}", Sha256::digest(content)) != self.system_hash {
            return None;
        }
        let Message::User { content } = prompt.as_ref() else {
            return None;
        };
        let [text] = content.as_slice() else {
            return None;
        };
        let input: Prompt = serde_json::from_str(text.as_text()?).ok()?;
        Some(match input.workflow {
            Workflow::Triage { .. } => Answer::Decision(baseline(&input.case)),
            Workflow::Observe { .. } => {
                Answer::Report(Observation::summarize(&input.case.evidence))
            }
        })
    }
}

impl Transport<MockScript> for OfflineRules {
    fn send(&self, request: CompletionRequest, exchange: Exchange) -> Opening<MockFrame> {
        let Some(decision) = self.complete(&request) else {
            return Opening::failed(ProviderError::Provider("invalid offline case".into()));
        };
        // Use Rig's in-memory framing for the computed response.
        MockCompletionModel::text(serde_json::to_string(&decision).expect("typed answer"))
            .transport
            .send(request, exchange)
    }
}

/// Only bounded codes may leave a remote model. Local evidence and policy
/// constrain its answer independently of any natural-language instruction.
fn validate(
    workflow: &Workflow,
    case: &Case,
    output: &str,
    remote: bool,
) -> Result<Answer, String> {
    if output.len() > 8192 {
        return Err("response too large".into());
    }
    match workflow {
        Workflow::Observe { .. } => {
            let report: Observation =
                serde_json::from_str(output).map_err(|_| "invalid observation")?;
            let expected = Observation::summarize(&case.evidence).finding;
            if expected != Finding::Observed && report.finding != expected {
                return Err("unsupported observation".into());
            }
            Ok(Answer::Report(report))
        }
        Workflow::Triage { review_warnings } => {
            let mut d: Decision = serde_json::from_str(output).map_err(|_| "invalid decision")?;
            if d.reasons.is_empty() {
                return Err("missing reason".into());
            }
            if remote {
                if !d.missing.is_empty()
                    || d.reasons.len() > 4
                    || d.reasons.iter().any(|r| {
                        !matches!(
                            r.as_str(),
                            "critical_severity"
                                | "observed_restarts"
                                | "not_ready"
                                | "observed_errors"
                                | "contradictory_evidence"
                                | "insufficient_evidence"
                                | "review_requested"
                                | "healthy"
                                | "resolved"
                                | "control_alert"
                        )
                    })
                {
                    return Err("unsafe decision data".into());
                }
                let local = baseline(case);
                if (local.verdict == Verdict::Important && d.verdict != Verdict::Important)
                    || (local.verdict == Verdict::NeedsReview && d.verdict == Verdict::NotImportant)
                {
                    return Err("unsupported downgrade".into());
                }
                d.missing = local.missing;
            }
            if case.alert.severity == "critical" && d.verdict != Verdict::Important {
                return Err("critical downgrade".into());
            }
            if *review_warnings
                && case.alert.status == "firing"
                && case.alert.severity == "warning"
                && d.verdict == Verdict::NotImportant
            {
                d.verdict = Verdict::NeedsReview;
                d.reasons.push("profile_review_required".into());
            }
            Ok(Answer::Decision(d))
        }
    }
}

pub(super) fn run(
    sink: Arc<dyn AuditSink>,
    backend: &Backend,
    profile: &AgentProfile,
    system: &str,
    workflow: &Workflow,
    case: &Case,
) -> Result<Answer, String> {
    let key = case.alert.key();
    let system_hash = format!("{:x}", Sha256::digest(system));
    let model = backend.model(system_hash.clone(), sink.clone(), key.clone());
    let prompt =
        json!({"workflow":workflow,"contract":workflow.contract(),"case":case}).to_string();
    let response = jaak_rig_runtime::run_turn(
        sink.clone(),
        &key,
        &profile.soul.sha256,
        system,
        prompt,
        model,
    )?;
    let answer = validate(
        workflow,
        case,
        &response,
        !matches!(backend, Backend::Offline),
    )?;
    let mut record = json!({"key":key,"calls":1,"backend":backend.name()});
    match &answer {
        Answer::Decision(d) => record["verdict"] = json!(d.verdict),
        Answer::Report(r) => record["finding"] = json!(r.finding),
    }
    sink.record("rig_result", &record)
        .map_err(|_| "audit unavailable")?;
    Ok(answer)
}
