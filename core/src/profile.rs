//! Versioned agent profile: identity, SOUL, memory, tools and policies, validated outside any prompt.

use std::collections::HashSet;
use std::fmt;
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;
use sha2::{Digest, Sha256};

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Debug, Deserialize, serde::Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub agent_id: String,
    pub owner: String,
    pub purpose: String,
}

#[derive(Clone, Debug, Deserialize, serde::Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SoulRef {
    pub path: String,
    pub sha256: String,
}

#[derive(Clone, Debug, Deserialize, serde::Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MemoryPolicy {
    pub notes_roots: Vec<String>,
    pub max_notes: usize,
    pub max_bytes_per_note: usize,
    pub grants_permissions: bool,
}

#[derive(Clone, Debug, Deserialize, serde::Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ToolGrant {
    pub name: String,
    pub access: String,
    pub max_calls: u32,
}

#[derive(Clone, Debug, Deserialize, serde::Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Policies {
    pub fail_closed_audit: bool,
    pub environment_exclusions: Vec<String>,
    pub forbidden_actions: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, serde::Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AgentProfile {
    pub schema_version: u32,
    pub id: String,
    pub profile_version: String,
    pub identity: Identity,
    pub soul: SoulRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instructions: Option<SoulRef>,
    pub memory: MemoryPolicy,
    pub tools: Vec<ToolGrant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connectors: Option<Vec<String>>,
    pub policies: Policies,
}

#[derive(Debug, PartialEq)]
pub enum ProfileError {
    Io(String),
    Parse(String),
    Invalid(String),
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(m) => write!(f, "profile io error: {m}"),
            Self::Parse(m) => write!(f, "profile parse error: {m}"),
            Self::Invalid(m) => write!(f, "profile invalid: {m}"),
        }
    }
}

impl std::error::Error for ProfileError {}

fn invalid<T>(msg: impl Into<String>) -> Result<T, ProfileError> {
    Err(ProfileError::Invalid(msg.into()))
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn is_relative_and_contained(path: &str) -> bool {
    let p = Path::new(path);
    p.components().count() == 1 && p.components().all(|c| matches!(c, Component::Normal(_)))
}

const MAX_PROFILE_BYTES: usize = 64 * 1024;
const MAX_SOUL_BYTES: usize = 64 * 1024;
const MAX_ROOTS: usize = 16;
const MAX_NOTES: usize = 100;
const MAX_NOTE_BYTES: usize = 1024 * 1024;

impl AgentProfile {
    pub fn connector_enabled(&self, name: &str) -> bool {
        match &self.connectors {
            Some(connectors) => connectors.iter().any(|connector| connector == name),
            None => false,
        }
    }

    pub fn validate(&self) -> Result<(), ProfileError> {
        if self.schema_version != SCHEMA_VERSION {
            return invalid("unsupported schema_version");
        }
        if self.id.is_empty()
            || !self
                .id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return invalid("id must match [a-z0-9-]+");
        }
        self.validate_policies()?;
        self.validate_tools()?;
        let roots_ok = self
            .memory
            .notes_roots
            .iter()
            .all(|r| is_relative_and_contained(r));
        if !roots_ok || !is_relative_and_contained(&self.soul.path) {
            return invalid("paths must be relative and stay inside the profile directory");
        }
        if let Some(instructions) = &self.instructions {
            if instructions.path != "AGENTS.md" || self.soul.path == instructions.path {
                return invalid("instructions path must be AGENTS.md");
            }
        }
        if let Some(connectors) = &self.connectors {
            let mut seen = HashSet::new();
            if connectors.iter().any(|name| {
                !matches!(
                    name.as_str(),
                    "prometheus_query" | "loki_query" | "tempo_search"
                ) || !seen.insert(name)
            }) {
                return invalid("connectors must be known and unique");
            }
        }
        if self.memory.notes_roots.len() > MAX_ROOTS
            || self.memory.max_notes > MAX_NOTES
            || self.memory.max_bytes_per_note > MAX_NOTE_BYTES
        {
            return invalid("memory limits exceed configured bounds");
        }
        Ok(())
    }

    fn validate_policies(&self) -> Result<(), ProfileError> {
        if self.memory.grants_permissions {
            return invalid("memory must not grant permissions");
        }
        if !self.policies.fail_closed_audit {
            return invalid("fail_closed_audit must be true");
        }
        if !self.policies.environment_exclusions.is_empty() {
            return invalid("automatic exclusion by environment is forbidden");
        }
        Ok(())
    }

    fn validate_tools(&self) -> Result<(), ProfileError> {
        let mut seen = HashSet::new();
        for tool in &self.tools {
            if self.policies.forbidden_actions.contains(&tool.name)
                || tool.access != "read"
                || !matches!(
                    tool.name.as_str(),
                    "prometheus_query" | "loki_query" | "tempo_search" | "prom_query"
                )
            {
                return invalid(format!("tool {} must be read-only", tool.name));
            }
            if tool.max_calls == 0 || !seen.insert(tool.name.as_str()) {
                return invalid(format!(
                    "tool {} has zero calls or is duplicated",
                    tool.name
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct LoadedProfile {
    pub profile: AgentProfile,
    pub soul_text: String,
    pub instructions_text: Option<String>,
    pub profile_sha256: String,
    pub dir: PathBuf,
}

fn read_regular(path: &Path, limit: usize) -> Result<Vec<u8>, ProfileError> {
    use std::io::Read;
    let io = |e: std::io::Error| ProfileError::Io(e.to_string());
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    // Verify the open descriptor, with no symlink following or FIFO blocking.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(io)?;
    let metadata = file.metadata().map_err(io)?;
    if !metadata.is_file() || metadata.nlink() != 1 || metadata.len() > limit as u64 {
        return invalid("expected a bounded regular file without links");
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(io)?;
    if bytes.len() > limit {
        return invalid("file exceeds limit");
    }
    Ok(bytes)
}

impl LoadedProfile {
    pub fn instructions_valid(&self) -> bool {
        let soul_path = self.dir.join(&self.profile.soul.path);
        let Ok(soul) = read_regular(&soul_path, MAX_SOUL_BYTES) else {
            return false;
        };
        if self.soul_text.as_bytes() != soul || sha256_hex(&soul) != self.profile.soul.sha256 {
            return false;
        }
        match (&self.profile.instructions, &self.instructions_text) {
            (Some(reference), Some(text)) => {
                read_regular(&self.dir.join(&reference.path), MAX_SOUL_BYTES).is_ok_and(|bytes| {
                    !bytes.is_empty()
                        && !text.trim().is_empty()
                        && sha256_hex(&bytes) == reference.sha256
                        && text.as_bytes() == bytes
                })
            }
            (None, None) => true,
            _ => false,
        }
    }

    pub fn load(dir: impl AsRef<Path>) -> Result<Self, ProfileError> {
        let dir = dir.as_ref().to_path_buf();
        if dir.is_symlink() {
            return invalid("profile directory is a link");
        }
        let raw = read_regular(&dir.join("profile.json"), MAX_PROFILE_BYTES)?;
        let profile: AgentProfile =
            serde_json::from_slice(&raw).map_err(|e| ProfileError::Parse(e.to_string()))?;
        profile.validate()?;
        let soul = read_regular(&dir.join(&profile.soul.path), MAX_SOUL_BYTES)?;
        if sha256_hex(&soul) != profile.soul.sha256 {
            return invalid(
                "SOUL sha256 mismatch (tampered or edited without a new profile version)",
            );
        }
        let soul_text = String::from_utf8(soul).map_err(|e| ProfileError::Parse(e.to_string()))?;
        let instructions_text = if let Some(reference) = &profile.instructions {
            let bytes = read_regular(&dir.join(&reference.path), MAX_SOUL_BYTES)?;
            if bytes.is_empty() {
                return invalid("instructions must not be empty");
            }
            if sha256_hex(&bytes) != reference.sha256 {
                return invalid("instructions sha256 mismatch");
            }
            Some(String::from_utf8(bytes).map_err(|e| ProfileError::Parse(e.to_string()))?)
        } else {
            None
        };
        Ok(Self {
            profile,
            soul_text,
            instructions_text,
            profile_sha256: sha256_hex(&raw),
            dir,
        })
    }
}
