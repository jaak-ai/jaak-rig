#![allow(dead_code)]
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use jaak_rig_core::audit::{Clock, FaultyJournal, ManualClock};
use jaak_rig_core::profile::LoadedProfile;
use jaak_rig_examples::handoff::{Decisor, Delivery, UnconfiguredDecisor};
use jaak_rig_examples::model::*;
use jaak_rig_examples::readers::ContextReader;
use jaak_rig_examples::service::{Triage, TriageConfig};
use jaak_rig_examples::webhook::Receiver;
use serde_json::{json, Value};

pub const TOKEN: &str = "fictional-token";

pub fn profile() -> LoadedProfile {
    LoadedProfile::load(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("triage")).unwrap()
}

/// Answers by purpose; counts every call. Unlisted purposes return Ok(0).
pub struct FakeReader {
    pub answers: Mutex<HashMap<&'static str, (Status, Option<f64>)>>,
    pub calls: Mutex<Vec<String>>,
}

impl FakeReader {
    pub fn healthy() -> Arc<Self> {
        let answers = HashMap::from([
            ("log_volume", (Status::Ok, Some(100.0))),
            ("edge_volume", (Status::Ok, Some(500.0))),
        ]);
        Arc::new(Self {
            answers: Mutex::new(answers),
            calls: Mutex::new(Vec::new()),
        })
    }
    pub fn set(&self, purpose: &'static str, status: Status, value: Option<f64>) {
        self.answers
            .lock()
            .unwrap()
            .insert(purpose, (status, value));
    }
    pub fn fail_all(&self) {
        for p in [
            "restarts",
            "not_ready",
            "log_volume",
            "log_errors",
            "still_firing",
            "error_traces",
            "edge_5xx",
            "edge_volume",
        ] {
            self.set(p, Status::Error, None);
        }
    }
}

impl ContextReader for FakeReader {
    fn run(&self, spec: &QuerySpec) -> ContextItem {
        self.calls.lock().unwrap().push(spec.purpose.to_string());
        let (status, value) = self
            .answers
            .lock()
            .unwrap()
            .get(spec.purpose)
            .copied()
            .unwrap_or((Status::Ok, Some(0.0)));
        ContextItem {
            purpose: spec.purpose.into(),
            tool: spec.tool.into(),
            expr: spec.expr.clone().unwrap_or_default(),
            status,
            value,
            detail: String::new(),
        }
    }
}

pub struct ScriptedDecisor {
    pub fail: Mutex<bool>,
    pub delivered: Mutex<Vec<String>>,
}

impl Decisor for ScriptedDecisor {
    fn deliver(&self, recommendation: &jaak_rig_examples::handoff::Recommendation<'_>) -> Delivery {
        let key = recommendation.key;
        let alert = recommendation.alert;
        if *self.fail.lock().unwrap() {
            return Delivery::Failed("downstream_down".into());
        }
        assert_eq!(key, alert.key());
        let mut accepted = self.delivered.lock().unwrap();
        if !accepted.iter().any(|k| k == key) {
            accepted.push(key.into());
        }
        Delivery::Delivered
    }
}

pub struct Rig {
    pub receiver: Receiver,
    pub triage: Arc<Triage>,
    pub audit: Arc<FaultyJournal>,
    pub reader: Arc<FakeReader>,
    pub clock: Arc<ManualClock>,
}

pub fn rig_with(decisor: Arc<dyn Decisor>, cfg: TriageConfig) -> Rig {
    let clock = Arc::new(ManualClock::new(1_000_000));
    let audit = Arc::new(FaultyJournal::new(clock.clone()));
    let reader = FakeReader::healthy();
    let triage = Arc::new(Triage::new(
        audit.clone(),
        reader.clone(),
        decisor,
        profile(),
        clock.clone() as Arc<dyn Clock>,
        cfg,
    ));
    let receiver = Receiver::new(triage.clone(), TOKEN);
    Rig {
        receiver,
        triage,
        audit,
        reader,
        clock,
    }
}

pub fn rig() -> Rig {
    rig_with(Arc::new(UnconfiguredDecisor), TriageConfig::default())
}

pub fn alert(name: &str, severity: &str, namespace: &str, status: &str, fp: &str) -> Value {
    json!({"status": status, "fingerprint": fp, "startsAt": "2026-01-01T00:00:00Z",
           "labels": {"alertname": name, "severity": severity, "namespace": namespace, "pod": "demo-api-1"},
           "annotations": {"summary": "fictional"}})
}

pub fn body(alerts: Vec<Value>) -> Vec<u8> {
    serde_json::to_vec(&json!({"version": "4", "status": "firing", "alerts": alerts})).unwrap()
}

pub fn kinds(rig: &Rig) -> Vec<String> {
    rig.audit.entries().iter().map(|e| e.kind.clone()).collect()
}

pub fn norm(name: &str, severity: &str, namespace: &str, status: &str) -> NormalizedAlert {
    let payload = json!({"alerts": [alert(name, severity, namespace, status, "fp")]});
    jaak_rig_examples::intake::normalize(&payload)
        .unwrap()
        .remove(0)
}

pub fn item(purpose: &'static str, status: Status, value: Option<f64>) -> ContextItem {
    ContextItem {
        purpose: purpose.into(),
        tool: "prometheus_query".into(),
        expr: "q".into(),
        status,
        value,
        detail: String::new(),
    }
}

pub fn healthy_items() -> Vec<ContextItem> {
    vec![
        item("restarts", Status::Ok, Some(0.0)),
        item("not_ready", Status::Ok, Some(0.0)),
        item("log_volume", Status::Ok, Some(50.0)),
        item("log_errors", Status::Ok, Some(0.0)),
        item("edge_5xx", Status::Ok, Some(0.0)),
        item("edge_volume", Status::Ok, Some(100.0)),
        item("still_firing", Status::Ok, Some(1.0)),
    ]
}
