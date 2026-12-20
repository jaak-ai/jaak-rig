#[test]
fn redaction_masks_secrets_and_caps_length() {
    let masked =
        jaak_rig_core::redact::redact("password=fictional-pass and Bearer fictional-value ok");
    assert!(
        !masked.contains("fictional-pass")
            && !masked.contains("fictional-value")
            && masked.contains("ok")
    );
    assert!(jaak_rig_core::redact::redact(&"x".repeat(2000)).ends_with("...[truncated]"));
}
