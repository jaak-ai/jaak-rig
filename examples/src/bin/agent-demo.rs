//! Offline runner for the two example profiles.
use jaak_rig_core::{
    audit::{read_entries, AuditSink, FileJournal, SystemClock},
    memory::NotesProvider,
    profile::LoadedProfile,
};
use jaak_rig_examples::{
    handoff::LocalInbox,
    readers::{Snapshot, MAX_BODY_BYTES as MAX_SNAPSHOT},
    service::{Triage, TriageConfig},
    webhook::{Receiver, Response, MAX_BODY_BYTES},
};
use serde_json::json;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

const HEADER_CAP: usize = 8192;
const TIMEOUT: Duration = Duration::from_secs(3);

fn request(socket: &mut TcpStream, r: &Receiver) -> Response {
    let deadline = Instant::now() + TIMEOUT;
    let mut bytes = [0u8; HEADER_CAP];
    let mut used = 0;
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut headers);
    let end = loop {
        if used == HEADER_CAP {
            return r.reject(431, "large_header");
        }
        if Instant::now() >= deadline {
            return r.reject(408, "deadline");
        }
        match socket.read(&mut bytes[used..]) {
            Ok(0) | Err(_) => return r.reject(400, "short_header"),
            Ok(n) => used += n,
        }
        if bytes[..used].windows(4).any(|w| w == b"\r\n\r\n") {
            match req.parse(&bytes[..used]) {
                Ok(httparse::Status::Complete(end)) => break end,
                _ => return r.reject(400, "invalid_header"),
            }
        }
    };
    if req.method != Some("POST") || req.path != Some("/alerts") {
        return r.reject(404, "unknown_route");
    }
    let mut auth = None;
    let mut len = None;
    for h in req.headers.iter() {
        let value = std::str::from_utf8(h.value).ok();
        if h.name.eq_ignore_ascii_case("authorization") {
            if auth.is_some() || value.is_none() {
                return r.reject(401, "invalid_auth");
            }
            auth = value;
        } else if h.name.eq_ignore_ascii_case("content-length") {
            if len.is_some() {
                return r.reject(400, "ambiguous_length");
            }
            len = value
                .filter(|v| v.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|v| v.parse::<usize>().ok());
            if len.is_none() {
                return r.reject(400, "bad_length");
            }
        } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
            return r.reject(400, "unsupported_transfer");
        }
    }
    if let Err(response) = r.authenticate(auth) {
        return response;
    }
    let Some(size) = len else {
        return r.reject(411, "length_required");
    };
    if size > MAX_BODY_BYTES {
        return r.reject(413, "payload_too_large");
    }
    if used - end > size {
        return r.reject(400, "extra_bytes");
    }
    let mut body = vec![0; size];
    let mut filled = used - end;
    body[..filled].copy_from_slice(&bytes[end..used]);
    while filled < size {
        if Instant::now() >= deadline {
            return r.reject(408, "deadline");
        }
        match socket.read(&mut body[filled..]) {
            Ok(0) | Err(_) => return r.reject(400, "short_body"),
            Ok(n) => filled += n,
        }
    }
    r.handle(auth, &body)
}

fn serve(socket: &mut TcpStream, r: &Receiver) -> std::io::Result<()> {
    socket.set_read_timeout(Some(TIMEOUT))?;
    socket.set_write_timeout(Some(TIMEOUT))?;
    let Response { status, body } = request(socket, r);
    let payload = body.to_string();
    let reason = if status == 200 { "OK" } else { "Rejected" };
    write!(socket,"HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{payload}",payload.len())
}

fn clean_path(path: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path.file_name().ok_or("path needs a file name")?;
    Ok(parent.canonicalize()?.join(name))
}

fn same_file(a: &Path, b: &Path) -> Result<bool, Box<dyn std::error::Error>> {
    if a.exists() && b.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let am = a.metadata()?;
            let bm = b.metadata()?;
            if am.dev() == bm.dev() && am.ino() == bm.ino() {
                return Ok(true);
            }
        }
    }
    Ok(clean_path(a)? == clean_path(b)?)
}

fn check_input_isolated(
    input: &Path,
    journal: &Path,
    snapshot: &Path,
    profile: &LoadedProfile,
) -> Result<(), Box<dyn std::error::Error>> {
    for protected in [
        journal.to_path_buf(),
        snapshot.to_path_buf(),
        profile.dir.join("profile.json"),
        profile.dir.join(&profile.profile.soul.path),
        profile.dir.join("AGENTS.md"),
    ] {
        if same_file(input, &protected)? {
            return Err("input aliases journal, snapshot, or profile file".into());
        }
    }
    Ok(())
}

fn load_input(path: &Path) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let metadata = path.symlink_metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_BODY_BYTES as u64 {
        return Err("input must be a bounded regular file".into());
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_BODY_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_BODY_BYTES {
        return Err("input too large".into());
    }
    Ok(bytes)
}

fn build_receiver(
    loaded: LoadedProfile,
    opts: &Options,
    token: &str,
) -> Result<(Receiver, Arc<FileJournal>), Box<dyn std::error::Error>> {
    let journal = &opts.journal;
    let snapshot_path = &opts.snapshot;
    if clean_path(journal)?.starts_with(loaded.dir.canonicalize()?)
        || same_file(journal, snapshot_path)?
    {
        return Err("keep journal separate from profile and snapshot".into());
    }
    if journal.exists() {
        use std::os::unix::fs::MetadataExt;
        if journal.symlink_metadata()?.nlink() != 1 {
            return Err("journal must not have aliases".into());
        }
    }
    if loaded.profile.instructions.is_none() || loaded.profile.connectors.is_none() {
        return Err("profile requires instructions and connectors fields".into());
    }
    let notes = NotesProvider::new(&loaded.dir, &loaded.profile.memory);
    if !std::fs::symlink_metadata(snapshot_path)?.is_file() {
        return Err("expected regular file".into());
    }
    let mut bytes = Vec::new();
    std::fs::File::open(snapshot_path)?
        .take(MAX_SNAPSHOT as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_SNAPSHOT {
        return Err("snapshot too large".into());
    }
    let snapshot = Snapshot(serde_json::from_slice(&bytes)?);
    let clock = Arc::new(SystemClock);
    let log = Arc::new(FileJournal::open(journal, clock.clone())?);
    let entries = read_entries(journal)?;
    let inbox = LocalInbox::restore(log.clone(), &entries)?;
    let profile_hash = loaded.profile_sha256.clone();
    let triage = Triage::new(
        log.clone(),
        Arc::new(snapshot),
        Arc::new(inbox),
        loaded,
        clock,
        TriageConfig::default(),
    )
    .with_notes(notes);
    triage.validate_runtime()?;
    let backend = triage.backend_name();
    let identity = triage.profile_identity();
    let receiver = Receiver::recover(Arc::new(triage), token, &entries)?;
    if receiver
        .authenticate(Some(&format!("Bearer {token}")))
        .is_err()
    {
        return Err("invalid configuration".into());
    }
    log.record("startup",&json!({"engine":"rig-0.47.2","backend":backend,"profile":identity,"profile_sha256":profile_hash,"mode":if opts.input.is_some(){"local_file"}else{"loopback"}}))?;
    Ok((receiver, log))
}

struct Options {
    profile: PathBuf,
    journal: PathBuf,
    snapshot: PathBuf,
    input: Option<PathBuf>,
    port: u16,
    limit: usize,
}
fn options(args: &[String], allow_port_limit: bool) -> Result<Options, Box<dyn std::error::Error>> {
    let mut profile = None;
    let mut journal = None;
    let mut snapshot = None;
    let mut input = None;
    let mut port = None;
    let mut limit = None;

    let mut i = 0;
    while i < args.len() {
        let key = &args[i];
        i += 1;
        let value = args.get(i).ok_or("missing option value")?;
        i += 1;
        match key.as_str() {
            "--profile" if profile.is_none() => profile = Some(PathBuf::from(value)),
            "--journal" if journal.is_none() => journal = Some(PathBuf::from(value)),
            "--snapshot" if snapshot.is_none() => snapshot = Some(PathBuf::from(value)),
            "--input" if !allow_port_limit && input.is_none() => input = Some(PathBuf::from(value)),
            "--port" if allow_port_limit && port.is_none() => port = Some(value.parse()?),
            "--limit" if allow_port_limit && limit.is_none() => limit = Some(value.parse()?),
            _ => return Err("unknown or unsupported option".into()),
        }
    }
    Ok(Options {
        profile: profile.ok_or("missing --profile")?,
        journal: journal.ok_or("missing --journal")?,
        snapshot: snapshot.ok_or("missing --snapshot")?,
        input,

        port: port.unwrap_or(0),
        limit: limit.unwrap_or(usize::MAX),
    })
}

fn run_cli(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let opts = options(args, false)?;
    let input = opts.input.as_deref().ok_or("missing --input")?;
    let loaded = LoadedProfile::load(&opts.profile)?;
    check_input_isolated(input, &opts.journal, &opts.snapshot, &loaded)?;
    let bytes = load_input(input)?;
    let token = "local-trusted-file-sentinel";
    let (receiver, _log) = build_receiver(loaded, &opts, token)?;
    receiver.retry_pending()?;
    let response = receiver.handle(Some(&format!("Bearer {token}")), &bytes);
    if response.status != 200 {
        return Err("input processing failed".into());
    }
    println!("{}", response.body);
    Ok(())
}

fn serve_cli(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let opts = options(args, true)?;
    let token = std::env::var("RIG_DEMO_TEST_BEARER").map_err(|_| "missing fictional bearer")?;
    let loaded = LoadedProfile::load(&opts.profile)?;
    let (receiver, log) = build_receiver(loaded, &opts, &token)?;
    receiver.retry_pending()?;
    let listener = TcpListener::bind(("127.0.0.1", opts.port))?;
    listener.set_nonblocking(true)?;
    println!("{}", listener.local_addr()?);
    let mut served = 0;
    let mut next = Instant::now() + Duration::from_secs(2);
    while served < opts.limit {
        if Instant::now() >= next {
            receiver.retry_pending()?;
            next = Instant::now() + Duration::from_secs(2);
        }
        match listener.accept() {
            Ok((mut socket, _)) => {
                if serve(&mut socket, &receiver).is_err() {
                    log.record("connection_error", &json!({}))?;
                }
                served += 1;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10))
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("inbox") if args.len() == 3 && args[1] == "--journal" => {
            let entries = read_entries(&args[2])?;
            jaak_rig_core::audit::verify_entries(&entries)?;
            for record in entries.into_iter().filter(|e| e.kind == "inbox_pending") {
                println!("{}", record.data);
            }
            Ok(())
        }
        Some("inbox") => Err("usage: agent-demo inbox --journal PATH".into()),
        Some("run") => run_cli(&args[1..]),
        Some("serve") => serve_cli(&args[1..]),
        _ => Err("usage: agent-demo run|serve|inbox ...".into()),
    }
}
