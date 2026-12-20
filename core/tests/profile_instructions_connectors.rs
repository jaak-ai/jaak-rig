mod common;

use jaak_rig_core::profile::{AgentProfile, LoadedProfile, ProfileError};
use serde_json::{json, Value};

fn make_profile(edit: impl FnOnce(&mut Value)) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let mut profile = common::sample();
    edit(&mut profile);
    common::write_profile(dir.path(), &profile);
    dir
}

#[test]
fn instructions_are_loaded_and_drift_is_detected() {
    let body = "Use only the supplied evidence.\n";
    let dir = make_profile(|p| {
        p["instructions"] = json!({"path": "AGENTS.md", "sha256": common::sha(body.as_bytes())});
    });
    std::fs::write(dir.path().join("AGENTS.md"), body).unwrap();
    let loaded = LoadedProfile::load(dir.path()).unwrap();
    assert_eq!(loaded.instructions_text.as_deref(), Some(body));
    assert!(loaded.instructions_valid());
    std::fs::write(dir.path().join("AGENTS.md"), "changed\n").unwrap();
    assert!(!loaded.instructions_valid());
}

#[test]
fn instructions_path_is_fixed_to_agents_md() {
    let dir = make_profile(|p| {
        p["instructions"] = json!({"path": "other.md", "sha256": common::sha(b"x")})
    });
    std::fs::write(dir.path().join("other.md"), "x").unwrap();
    assert!(matches!(
        LoadedProfile::load(dir.path()),
        Err(ProfileError::Invalid(_))
    ));
}

#[test]
fn absent_and_empty_connectors_enable_nothing() {
    let legacy: AgentProfile = serde_json::from_value(common::sample()).unwrap();
    assert!(!legacy.connector_enabled("prometheus_query"));
    assert!(!legacy.connector_enabled("loki_query"));
    assert!(!legacy.connector_enabled("tempo_search"));
    assert!(!legacy.connector_enabled("unknown"));

    let dir = make_profile(|p| p["connectors"] = json!([]));
    let explicit = LoadedProfile::load(dir.path()).unwrap().profile;
    assert!(!explicit.connector_enabled("prometheus_query"));
    assert!(explicit.validate().is_ok());
}

#[test]
fn unknown_or_duplicate_connectors_are_rejected_and_legacy_hash_stays_same() {
    let mut legacy = common::sample();
    let profile: AgentProfile = serde_json::from_value(legacy.clone()).unwrap();
    assert_eq!(serde_json::to_value(&profile).unwrap(), legacy);
    legacy["connectors"] = json!(["bad"]);
    assert!(serde_json::from_value::<AgentProfile>(legacy)
        .unwrap()
        .validate()
        .is_err());
    let dir = make_profile(|p| p["connectors"] = json!(["loki_query", "loki_query"]));
    assert!(LoadedProfile::load(dir.path()).is_err());
}

#[test]
fn empty_invalid_utf8_and_tampered_instructions_are_rejected() {
    for body in [Vec::new(), vec![0xff]] {
        let dir = make_profile(|p| {
            p["instructions"] = json!({"path": "AGENTS.md", "sha256": common::sha(&body)});
        });
        std::fs::write(dir.path().join("AGENTS.md"), body).unwrap();
        assert!(LoadedProfile::load(dir.path()).is_err());
    }

    let body = b"verified instructions";
    let dir = make_profile(|p| {
        p["instructions"] = json!({"path": "AGENTS.md", "sha256": common::sha(body)});
    });
    std::fs::write(dir.path().join("AGENTS.md"), body).unwrap();
    let loaded = LoadedProfile::load(dir.path()).unwrap();
    std::fs::write(dir.path().join("AGENTS.md"), "tampered").unwrap();
    assert!(!loaded.instructions_valid());
}

#[test]
fn linked_instructions_and_shared_documents_are_not_accepted() {
    let dir = make_profile(|p| {
        p["instructions"] =
            json!({"path":"AGENTS.md","sha256":common::sha(common::SOUL.as_bytes())})
    });
    let doc = dir.path().join("AGENTS.md");
    std::fs::hard_link(dir.path().join("SOUL.md"), &doc).unwrap();
    assert!(LoadedProfile::load(dir.path()).is_err());
}
