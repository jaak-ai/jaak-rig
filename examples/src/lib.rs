//! Demo triage agent: alert receiver, bounded read-only context, deterministic decision,
//! durable audit, pending handoff. Profile: `triage`.
pub mod dedup;
pub mod handoff;
pub mod intake;
pub mod model;
pub use jaak_rig_connectors::{queries, readers};
mod rig;
pub mod rules;
pub mod service;
pub mod webhook;

mod workflow;
