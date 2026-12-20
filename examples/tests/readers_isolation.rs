mod common;
use std::path::PathBuf;
use std::sync::Mutex;

use jaak_rig_examples::model::Status;
use jaak_rig_examples::queries::{plan, safe_label};
use jaak_rig_examples::readers::{ContextReader, HttpGet, HttpReaders};

struct FakeHttp {
    reply: Result<String, String>,
    seen: Mutex<Vec<(String, String)>>,
}

impl HttpGet for FakeHttp {
    fn get(&self, url: &str, query: &[(&str, String)]) -> Result<String, String> {
        self.seen.lock().unwrap().push((
            url.to_string(),
            query.first().map(|q| q.1.clone()).unwrap_or_default(),
        ));
        self.reply.clone()
    }
}

type Seen = Vec<(String, String)>;

fn run(reply: Result<String, String>, purpose: &str) -> (Status, Option<f64>, Seen) {
    let http = FakeHttp {
        reply,
        seen: Mutex::new(vec![]),
    };
    let readers = HttpReaders::new(
        &http,
        Some("http://prom.invalid/"),
        Some("http://loki.invalid"),
        Some("http://tempo.invalid"),
    );
    let mut alert = common::norm("DemoLatency", "warning", "demo-prod", "firing");
    alert.labels.insert("service".into(), "demo-api".into());
    let spec = plan(&alert, 900)
        .into_iter()
        .find(|s| s.purpose == purpose)
        .unwrap();
    let item = readers.run(&spec);
    (item.status, item.value, http.seen.into_inner().unwrap())
}

const VECTOR: &str =
    r#"{"status":"success","data":{"result":[{"value":[0,"2"]},{"value":[0,"3"]}]}}"#;

#[test]
fn prometheus_vector_is_summed_and_uses_the_query_endpoint() {
    let (status, value, seen) = run(Ok(VECTOR.into()), "restarts");
    assert_eq!((status, value), (Status::Ok, Some(5.0)));
    assert_eq!(seen[0].0, "http://prom.invalid/api/v1/query");
}

#[test]
fn loki_and_tempo_use_their_read_endpoints() {
    assert_eq!(
        run(Ok(VECTOR.into()), "log_errors").2[0].0,
        "http://loki.invalid/loki/api/v1/query"
    );
    let (status, value, seen) = run(Ok(r#"{"traces":[{},{}]}"#.into()), "error_traces");
    assert_eq!(
        (status, value, seen[0].0.as_str()),
        (Status::Ok, Some(2.0), "http://tempo.invalid/api/search")
    );
}

#[test]
fn empty_error_and_odd_shapes_are_never_ok() {
    assert_eq!(
        run(
            Ok(r#"{"status":"success","data":{"result":[]}}"#.into()),
            "restarts"
        )
        .0,
        Status::Empty
    );
    for bad in [
        "garbage",
        r#"{"status":"error"}"#,
        r#"{"status":"success","data":{"result":"x"}}"#,
    ] {
        assert_eq!(run(Ok(bad.into()), "restarts").0, Status::Error, "{bad}");
    }
    assert_eq!(run(Err("HTTP 500".into()), "restarts").0, Status::Error);
    assert_eq!(
        run(Ok("x".repeat(300_000)), "restarts").0,
        Status::Error,
        "oversized responses are refused"
    );
}

#[test]
fn unsafe_labels_are_refused_instead_of_interpolated() {
    let alert = common::norm("DemoLatency", "warning", "x\"} or vector(1) #", "firing");
    let specs = plan(&alert, 900);
    assert!(specs
        .iter()
        .filter(|s| s.purpose == "restarts")
        .all(|s| s.expr.is_none() && s.skip_reason == "unsafe_label:namespace"));
    assert!(specs
        .iter()
        .all(|s| !s.expr.clone().unwrap_or_default().contains("vector(1)")));
    assert!(
        safe_label("demo-api.v1").is_some()
            && safe_label("a b").is_none()
            && safe_label(&"a".repeat(129)).is_none()
    );
}

#[test]
fn plan_is_bounded_and_edge_queries_are_tunnel_wide() {
    let specs = plan(
        &common::norm("DemoLatency", "warning", "demo-prod", "firing"),
        900,
    );
    assert_eq!(specs.len(), 8);
    assert!(specs
        .iter()
        .filter(|s| s.purpose.starts_with("edge_"))
        .all(|s| !s.expr.clone().unwrap().contains("namespace")));
}

#[test]
fn unconfigured_source_is_reported_as_skipped() {
    let http = FakeHttp {
        reply: Ok(VECTOR.into()),
        seen: Mutex::new(vec![]),
    };
    let readers = HttpReaders::new(&http, None, None, None);
    let spec = plan(
        &common::norm("DemoLatency", "warning", "demo-prod", "firing"),
        900,
    )
    .remove(0);
    assert_eq!(readers.run(&spec).status, Status::Skipped);
    assert!(http.seen.lock().unwrap().is_empty());
}

fn sources(dir: &str) -> Vec<(String, String)> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(dir);
    std::fs::read_dir(root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "rs"))
        .map(|p| {
            (
                p.file_name().unwrap().to_string_lossy().to_string(),
                std::fs::read_to_string(p).unwrap(),
            )
        })
        .collect()
}

#[test]
fn triage_source_has_no_network_process_or_mutating_capability() {
    let forbidden = [
        "std::net",
        "reqwest",
        "hyper",
        "TcpStream",
        "std::process",
        "Command::new",
        ".post(",
        ".put(",
        ".delete(",
        ".patch(",
        "kubectl",
        "remove_file",
        "fs::write",
    ];
    for (name, text) in sources("src")
        .into_iter()
        .chain(sources("../connectors/src"))
        .chain(sources("../runtime/src"))
    {
        for word in forbidden {
            assert!(
                !text.contains(word),
                "{name} contains forbidden capability: {word}"
            );
        }
    }
}

#[test]
fn every_source_and_test_file_stays_within_500_lines() {
    for dir in [
        "src",
        "tests",
        "../core/src",
        "../core/tests",
        "../connectors/src",
        "../audit/src",
        "../runtime/src",
        "src/bin",
        "src/rig",
    ] {
        for (name, text) in sources(dir) {
            assert!(text.lines().count() <= 500, "{dir}/{name}");
        }
    }
}
