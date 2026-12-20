//! Synchronous ACK after durable completion. The journal doubles as a replay queue.
use jaak_rig_core::audit::JournalEntry;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use subtle::ConstantTimeEq;

use crate::intake::normalize;
use crate::model::NormalizedAlert;
use crate::service::{Outcome, Triage};

pub const MAX_BODY_BYTES: usize = 1_048_576;
const MAX_BATCH: usize = 100;
const MAX_PENDING: usize = 1000;

pub struct Response {
    pub status: u16,
    pub body: Value,
}
fn reply(status: u16, code: &str) -> Response {
    Response {
        status,
        body: json!({"ok":false,"status":code}),
    }
}

type Pending = HashMap<String, (u64, usize, NormalizedAlert)>;
pub struct Receiver {
    triage: Arc<Triage>,
    pending: Mutex<Pending>,
    token: Option<[u8; 32]>,
}
impl Receiver {
    pub fn new(triage: Arc<Triage>, token: &str) -> Self {
        let valid =
            !token.is_empty() && token.len() <= 512 && token.bytes().all(|c| c.is_ascii_graphic());
        Self {
            triage,
            pending: Mutex::default(),
            token: valid.then(|| Sha256::digest(token).into()),
        }
    }
    /// Call only with entries from a locked, verified journal.
    pub fn recover(
        triage: Arc<Triage>,
        token: &str,
        entries: &[JournalEntry],
    ) -> Result<Self, String> {
        jaak_rig_core::audit::verify_entries(entries).map_err(|_| "invalid journal chain")?;
        let mut r = Self::new(triage, token);
        r.triage.ledger.restore(entries);
        let pending = r.pending.get_mut().map_err(|_| "queue poisoned")?;
        for e in entries {
            match e.kind.as_str() {
                "received" => {
                    if e.data["profile"] != r.triage.profile_identity() {
                        return Err("profile mismatch".into());
                    }
                    let batch: Vec<NormalizedAlert> =
                        serde_json::from_value(e.data["pending"].clone())
                            .map_err(|_| "invalid replay data")?;
                    for (i, a) in batch.into_iter().enumerate() {
                        pending.entry(a.key()).or_insert((e.seq, i, a));
                    }
                }
                "completed" | "deduplicated" => {
                    pending.remove(e.data["key"].as_str().ok_or("missing key")?);
                }
                _ => {}
            }
        }
        Ok(r)
    }
    pub fn retry_pending(&self) -> Result<usize, String> {
        let mut pending = self.pending.lock().map_err(|_| "queue poisoned")?;
        let mut work: Vec<_> = pending.values().cloned().collect();
        work.sort_by_key(|(seq, i, _)| (*seq, *i));
        let mut done = 0;
        for (_, i, alert) in work {
            self.triage
                .audit()
                .record("retry", &json!({"key":alert.key()}))
                .map_err(|_| "audit unavailable")?;
            if let Outcome::Done(_) = self.triage.process(&alert, i) {
                pending.remove(&alert.key());
                done += 1;
            }
        }
        if pending.is_empty() {
            Ok(done)
        } else {
            Err("retry pending".into())
        }
    }
    pub fn reject(&self, status: u16, code: &'static str) -> Response {
        if self
            .triage
            .audit()
            .record("rejected", &json!({"status":status,"reason":code}))
            .is_err()
        {
            return reply(503, "audit_unavailable");
        }
        reply(status, code)
    }
    pub fn authenticate(&self, authorization: Option<&str>) -> Result<(), Response> {
        let Some(expected) = self.token else {
            return Err(self.reject(503, "unconfigured"));
        };
        let presented = authorization
            .and_then(|h| h.strip_prefix("Bearer "))
            .unwrap_or("");
        if presented.len() > 512 || !bool::from(expected.ct_eq(&Sha256::digest(presented))) {
            return Err(self.reject(401, "unauthorized"));
        }
        Ok(())
    }
    pub fn handle(&self, authorization: Option<&str>, body: &[u8]) -> Response {
        if let Err(r) = self.authenticate(authorization) {
            return r;
        }
        if body.len() > MAX_BODY_BYTES {
            return self.reject(413, "payload_too_large");
        }
        let Ok(payload) = serde_json::from_slice::<Value>(body) else {
            return self.reject(400, "invalid_json");
        };
        if payload["alerts"]
            .as_array()
            .is_some_and(|a| a.len() > MAX_BATCH)
        {
            return self.reject(413, "batch_too_large");
        }
        let alerts = match normalize(&payload) {
            Ok(a) => a,
            Err(reason) => return self.reject(400, reason),
        };
        // Never persist a credential echoed in a query identifier.
        let bearer = authorization
            .and_then(|s| s.strip_prefix("Bearer "))
            .expect("authenticated");
        if alerts.iter().any(|a| {
            std::iter::once(&a.name)
                .chain(a.labels.values())
                .any(|v| v.contains(bearer))
        }) {
            return self.reject(400, "sensitive_identifier");
        }
        let Ok(mut pending) = self.pending.try_lock() else {
            return self.reject(503, "busy");
        };
        let extra = alerts
            .iter()
            .filter(|a| !pending.contains_key(&a.key()))
            .count();
        if pending.len() + extra > MAX_PENDING {
            return self.reject(503, "queue_full");
        }
        let data = json!({"payload_sha256":format!("{:x}",Sha256::digest(body)),"profile":self.triage.profile_identity(),"pending":alerts});
        let Ok(receipt) = self.triage.audit().record("received", &data) else {
            return reply(503, "audit_unavailable");
        };
        for (i, a) in alerts.iter().enumerate() {
            pending
                .entry(a.key())
                .or_insert((receipt.seq, i, a.clone()));
        }
        let mut results = Vec::new();
        for (i, a) in alerts.iter().enumerate() {
            let index = pending.get(&a.key()).map(|v| v.1).unwrap_or(i);
            match self.triage.process(a, index) {
                Outcome::Done(v) => {
                    pending.remove(&a.key());
                    results.push(v);
                }
                Outcome::Retry(_) => return reply(503, "retry"),
            }
        }
        if self
            .triage
            .audit()
            .record("ack_ready", &json!({"receipt":receipt.seq,"status":200}))
            .is_err()
        {
            return reply(503, "audit_unavailable");
        }
        Response {
            status: 200,
            body: json!({"ok":true,"results":results}),
        }
    }
}
