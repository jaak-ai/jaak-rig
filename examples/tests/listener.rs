//! End-to-end local binary, ephemeral loopback port, no real service.
use jaak_rig_core::audit::{read_entries, verify_chain};
use serde_json::json;
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    process::{Command, Stdio},
};

#[test]
fn local_http_fixture_and_redelivery() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("events");
    let mut child = Command::new(env!("CARGO_BIN_EXE_agent-demo"))
        .args([
            "serve",
            "--profile",
            "triage",
            "--journal",
            path.to_str().unwrap(),
            "--snapshot",
            "fixtures/observations.json",
            "--port",
            "0",
            "--limit",
            "5",
        ])
        .env_clear()
        .env("RIG_DEMO_TEST_BEARER", "fictional-local")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut addr = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut addr)
        .unwrap();
    assert!(addr.starts_with("127.0.0.1:"));
    let body=json!({"alerts":[{"labels":{"alertname":"Demo","namespace":"demo","severity":"warning"},"annotations":{"summary":"secret=do-not-log"}}]}).to_string();
    let post = |headers: &str, len: usize| {
        let mut socket = TcpStream::connect(addr.trim()).unwrap();
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(8)))
            .unwrap();
        write!(socket,"POST /alerts HTTP/1.1\r\nHost: localhost\r\n{headers}Content-Length: {len}\r\n\r\n{body}").unwrap();
        let mut reply = String::new();
        socket.read_to_string(&mut reply).unwrap();
        reply
    };
    let auth = "Authorization: Bearer fictional-local\r\n";
    assert!(post("", body.len()).starts_with("HTTP/1.1 401"));
    assert!(post(&auth.repeat(2), body.len()).starts_with("HTTP/1.1 401"));
    assert!(post(auth, 1_048_577).starts_with("HTTP/1.1 413"));
    let reply = post(auth, body.len());
    assert!(
        reply.starts_with("HTTP/1.1 200")
            && reply.contains("important")
            && reply.contains("pod_restarts"),
        "{reply}"
    );
    assert!(post(auth, body.len()).contains("deduplicated"));
    assert!(child.wait().unwrap().success());
    verify_chain(&path).unwrap();
    let log = std::fs::read_to_string(&path).unwrap();
    assert!(!log.contains("do-not-log") && !log.contains("fictional-local"));
    let entries = read_entries(&path).unwrap();
    for stage in ["rig_start", "rig_completion", "rig_settled", "rig_result"] {
        assert_eq!(
            entries.iter().filter(|e| e.kind == stage).count(),
            1,
            "{stage}"
        );
    }
    let result = entries.iter().find(|e| e.kind == "rig_result").unwrap();
    assert_eq!(result.data["verdict"], "important");
    assert_eq!(result.data["calls"], 1);
    assert_eq!(entries.iter().filter(|e| e.kind == "completed").count(), 1);
    assert!(entries
        .iter()
        .any(|e| e.kind == "background" && e.data["matches"].as_array().unwrap().len() == 3));
    assert!(entries
        .iter()
        .any(|e| e.kind == "handoff" && e.data["status"] == "queued_local"));
    let queued: Vec<_> = entries
        .iter()
        .filter(|e| e.kind == "inbox_pending")
        .collect();
    assert_eq!(queued.len(), 1);
    assert!(queued[0].seq < entries.iter().find(|e| e.kind == "ack_ready").unwrap().seq);
}
