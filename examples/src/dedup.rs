//! Completion ledger. A key is `completed` only AFTER its audit records are durable,
//! so an audit failure can never make a retry look already processed.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use jaak_rig_core::audit::JournalEntry;

#[derive(Debug, Eq, PartialEq)]
pub enum Begin {
    Started,
    Duplicate,
    InFlight,
}

#[derive(Default)]
struct State {
    in_flight: HashSet<String>,
    completed: HashMap<String, u64>,
}

pub struct Ledger {
    ttl_ms: u64,
    state: Mutex<State>,
}

pub const COMPLETED_KIND: &str = "completed";

impl Ledger {
    pub fn new(ttl_ms: u64) -> Self {
        Self {
            ttl_ms,
            state: Mutex::new(State::default()),
        }
    }

    /// Rebuild completions from a durable journal after a restart.
    pub fn restore(&self, entries: &[JournalEntry]) {
        let Ok(mut s) = self.state.lock() else { return };
        for e in entries.iter().filter(|e| e.kind == COMPLETED_KIND) {
            if let Some(key) = e.data.get("key").and_then(|k| k.as_str()) {
                s.completed.insert(key.to_string(), e.ts_ms);
            }
        }
    }

    pub fn begin(&self, key: &str, now_ms: u64) -> Begin {
        let Ok(mut s) = self.state.lock() else {
            return Begin::InFlight;
        };
        s.completed
            .retain(|_, ts| now_ms.saturating_sub(*ts) < self.ttl_ms);
        if s.completed
            .get(key)
            .is_some_and(|ts| now_ms.saturating_sub(*ts) < self.ttl_ms)
        {
            return Begin::Duplicate;
        }
        if s.in_flight.insert(key.to_string()) {
            Begin::Started
        } else {
            Begin::InFlight
        }
    }

    pub fn complete(&self, key: &str, now_ms: u64) {
        if let Ok(mut s) = self.state.lock() {
            s.in_flight.remove(key);
            s.completed.insert(key.to_string(), now_ms);
        }
    }

    /// Release without completing: the next retry is processed again.
    pub fn abort(&self, key: &str) {
        if let Ok(mut s) = self.state.lock() {
            s.in_flight.remove(key);
        }
    }
}
