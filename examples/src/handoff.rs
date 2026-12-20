//! Local decision boundary. A durable inbox queues work for review without executing it.
use crate::model::{ContextItem, Decision, NormalizedAlert};
use jaak_rig_core::audit::{verify_entries, AuditSink, JournalEntry};
use jaak_rig_core::profile::AgentProfile;
use serde_json::{json, Value};
use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
};

/// Read-only evidence and a description of authority. This is never a command.
pub struct Recommendation<'a> {
    pub key: &'a str,
    pub alert: &'a NormalizedAlert,
    pub decision: &'a Decision,
    pub evidence: &'a [ContextItem],
    pub profile: &'a AgentProfile,
}

impl Recommendation<'_> {
    pub fn record(&self) -> Value {
        json!({
            "key":self.key, "profile":self.profile.id,"version":self.profile.profile_version,
            "verdict":self.decision.verdict.as_str(),"reasons":self.decision.reasons,
            "missing":self.decision.missing,"evidence":self.evidence.iter().map(ContextItem::to_json).collect::<Vec<_>>(),
            "allowed":self.profile.tools.iter().filter(|t|self.profile.connector_enabled(&t.name)).map(|t|&t.name).collect::<Vec<_>>(),
            "denied":self.profile.policies.forbidden_actions,"default":"deny"
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Delivery {
    Pending,
    Queued,
    Delivered,
    Failed(String),
}

pub trait Decisor: Send + Sync {
    /// Implementations must durably deduplicate by recommendation.key across retries.
    fn deliver(&self, recommendation: &Recommendation<'_>) -> Delivery;
}

pub struct UnconfiguredDecisor;

impl Decisor for UnconfiguredDecisor {
    fn deliver(&self, _: &Recommendation<'_>) -> Delivery {
        Delivery::Pending
    }
}

/// The verified, locked journal is the inbox. Duplicate delivery after a crash
/// reuses the first pending record. No external delivery is implied.
pub struct LocalInbox {
    sink: Arc<dyn AuditSink>,
    keys: Mutex<HashSet<String>>,
}

impl LocalInbox {
    pub fn restore(sink: Arc<dyn AuditSink>, entries: &[JournalEntry]) -> Result<Self, String> {
        verify_entries(entries).map_err(|_| "invalid inbox journal")?;
        let mut keys = HashSet::new();
        for event in entries.iter().filter(|e| e.kind == "inbox_pending") {
            let key = event.data["key"].as_str().ok_or("invalid inbox key")?;
            if !keys.insert(key.to_owned()) {
                return Err("duplicate inbox key".into());
            }
        }
        Ok(Self {
            sink,
            keys: Mutex::new(keys),
        })
    }
}
impl Decisor for LocalInbox {
    fn deliver(&self, recommendation: &Recommendation<'_>) -> Delivery {
        let Ok(mut keys) = self.keys.lock() else {
            return Delivery::Failed("inbox_locked".into());
        };
        if !keys.contains(recommendation.key) {
            if self
                .sink
                .record("inbox_pending", &recommendation.record())
                .is_err()
            {
                return Delivery::Failed("inbox_unavailable".into());
            }
            keys.insert(recommendation.key.to_owned());
        }
        Delivery::Queued
    }
}
