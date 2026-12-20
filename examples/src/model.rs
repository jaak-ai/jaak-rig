//! Example-specific decision types.
pub use jaak_rig_connectors::model::*;
use serde_json::{json, Value};
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Important,
    NeedsReview,
    NotImportant,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Important => "important",
            Self::NeedsReview => "needs_review",
            Self::NotImportant => "not_important",
        }
    }
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub verdict: Verdict,
    pub reasons: Vec<String>,
    pub missing: Vec<String>,
}

impl Decision {
    pub fn new(verdict: Verdict, reasons: &[&str]) -> Self {
        Self {
            verdict,
            reasons: reasons.iter().map(|r| r.to_string()).collect(),
            missing: Vec::new(),
        }
    }

    pub fn to_json(&self) -> Value {
        json!({"verdict": self.verdict.as_str(), "reasons": self.reasons, "missing": self.missing})
    }
}
