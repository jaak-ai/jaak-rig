#![allow(dead_code)]
use std::path::Path;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const SOUL: &str = "You are a fictional triage agent. Decide with evidence.\n";

pub fn sha(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn sample() -> Value {
    json!({
        "schema_version": 1, "id": "triage-demo", "profile_version": "1.0.0",
        "identity": {"agent_id": "demo-triage", "owner": "demo", "purpose": "fictional"},
        "soul": {"path": "SOUL.md", "sha256": sha(SOUL.as_bytes())},
        "memory": {"notes_roots": ["notes"], "max_notes": 3, "max_bytes_per_note": 64, "grants_permissions": false},
        "tools": [{"name": "prom_query", "access": "read", "max_calls": 2}],
        "policies": {"fail_closed_audit": true, "environment_exclusions": [], "forbidden_actions": ["delete", "write"]}
    })
}

pub fn write_profile(dir: &Path, profile: &Value) {
    std::fs::write(
        dir.join("profile.json"),
        serde_json::to_vec_pretty(profile).unwrap(),
    )
    .unwrap();
    std::fs::write(dir.join("SOUL.md"), SOUL).unwrap();
}
