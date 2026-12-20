//! Tool allowlist enforced in code, outside the prompt. Only the profile decides.

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

use crate::profile::AgentProfile;

#[derive(Debug, PartialEq)]
pub enum GateError {
    Unknown(String),
    Exhausted(String),
}

impl fmt::Display for GateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown(t) => write!(f, "tool {t} is not allowed by the profile"),
            Self::Exhausted(t) => write!(f, "tool {t} exhausted its call budget"),
        }
    }
}

impl std::error::Error for GateError {}

pub struct ToolGate {
    limits: HashMap<String, u32>,
    used: Mutex<HashMap<String, u32>>,
}

impl ToolGate {
    pub fn new(profile: &AgentProfile) -> Self {
        let allowed = profile.validate().is_ok();
        let limits = if allowed {
            profile
                .tools
                .iter()
                .map(|t| (t.name.clone(), t.max_calls))
                .collect()
        } else {
            HashMap::new()
        };
        Self {
            limits,
            used: Mutex::new(HashMap::new()),
        }
    }

    pub fn authorize(&self, tool: &str) -> Result<(), GateError> {
        let limit = *self
            .limits
            .get(tool)
            .ok_or_else(|| GateError::Unknown(tool.into()))?;
        let mut used = self
            .used
            .lock()
            .map_err(|_| GateError::Exhausted(tool.into()))?;
        let count = used.entry(tool.into()).or_insert(0);
        if *count >= limit {
            return Err(GateError::Exhausted(tool.into()));
        }
        *count += 1;
        Ok(())
    }

    pub fn remaining(&self, tool: &str) -> Option<u32> {
        let limit = *self.limits.get(tool)?;
        let used = self.used.lock().ok()?.get(tool).copied().unwrap_or(0);
        Some(limit.saturating_sub(used))
    }

    pub fn reset(&self) {
        if let Ok(mut used) = self.used.lock() {
            used.clear();
        }
    }
}
