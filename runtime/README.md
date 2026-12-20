# jaak-rig-runtime

This crate runs one Rig completion using a caller-provided model and records the run lifecycle through an `AuditSink`.

`run_turn` is synchronous and must be called outside an active Tokio runtime. It records `rig_start`, `rig_completion`, and `rig_settled` in order, failing closed when an audit write fails. A run that does not settle exactly one completion is rejected. Successful output is limited to 8192 UTF-8 bytes. The caller remains responsible for validating the response and recording any result event.
