//! Plain data shared by the read-only observation adapters.

use std::collections::BTreeMap;

use serde_json::{json, Value};

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct NormalizedAlert {
    pub source: String,
    pub fingerprint: String,
    pub name: String,
    pub status: String,
    pub severity: String,
    pub labels: BTreeMap<String, String>,
    pub annotations: BTreeMap<String, String>,
    pub starts_at: String,
}

impl NormalizedAlert {
    pub fn key(&self) -> String {
        use sha2::{Digest, Sha256};
        let id = json!([
            self.source,
            self.fingerprint,
            self.status,
            self.starts_at,
            self.severity,
            self.name
        ]);
        format!("{:x}", Sha256::digest(id.to_string()))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Ok,
    Empty,
    Error,
    Skipped,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Empty => "empty",
            Self::Error => "error",
            Self::Skipped => "skipped",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct QuerySpec {
    pub tool: &'static str,
    pub purpose: &'static str,
    pub expr: Option<String>,
    pub window_s: u64,
    pub skip_reason: String,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextItem {
    pub purpose: String,
    pub tool: String,
    pub expr: String,
    pub status: Status,
    pub value: Option<f64>,
    pub detail: String,
}

impl ContextItem {
    pub fn to_json(&self) -> Value {
        json!({"purpose": self.purpose, "tool": self.tool, "expr": self.expr,
               "status": self.status.as_str(), "value": self.value, "detail": self.detail})
    }
}
