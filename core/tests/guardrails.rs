mod common;
use jaak_rig_core::{
    audit::{FileJournal, SystemClock},
    profile::LoadedProfile,
};
use std::sync::Arc;

#[test]
fn single_writer_and_missing_delimiter() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("journal");
    let open = || FileJournal::open(&path, Arc::new(SystemClock));
    let j = open().unwrap();
    assert!(open().is_err());
    use jaak_rig_core::audit::AuditSink;
    j.record("test", &serde_json::json!({})).unwrap();
    drop(j);
    let data = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, data.trim_end()).unwrap();
    assert!(open().is_err());
}

#[test]
fn cannot_declare_a_mutation_as_read_only() {
    let d = tempfile::tempdir().unwrap();
    let mut profile = common::sample();
    profile["tools"][0]["name"] = serde_json::json!("restart");
    common::write_profile(d.path(), &profile);
    assert!(LoadedProfile::load(d.path()).is_err());
}

#[test]
fn profile_roots_cannot_redirect_into_context() {
    use jaak_rig_core::memory::NotesProvider;
    let d = tempfile::tempdir().unwrap();
    common::write_profile(d.path(), &common::sample());
    let profile = LoadedProfile::load(d.path()).unwrap();
    std::fs::create_dir(d.path().join("other")).unwrap();
    std::os::unix::fs::symlink("other", d.path().join("notes")).unwrap();
    assert!(NotesProvider::new(d.path(), &profile.profile.memory)
        .search("Demo")
        .is_err());
}

#[test]
fn changed_length_while_open_fails_closed() {
    use jaak_rig_core::audit::AuditSink;
    use std::io::Write;
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("events");
    let j = FileJournal::open(&p, Arc::new(SystemClock)).unwrap();
    j.record("first", &serde_json::json!({})).unwrap();
    std::fs::OpenOptions::new()
        .append(true)
        .open(&p)
        .unwrap()
        .write_all(b"torn")
        .unwrap();
    assert!(j.record("second", &serde_json::json!({})).is_err());
}
