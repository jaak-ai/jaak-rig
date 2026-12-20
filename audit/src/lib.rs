//! Durable, hash-chained audit journal. It fails closed: nothing is acknowledged
//! unless the entry was appended and fsynced.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct JournalEntry {
    pub seq: u64,
    pub ts_ms: u64,
    pub kind: String,
    pub data: Value,
    pub prev: String,
    pub hash: String,
}

#[derive(Clone, Debug, PartialEq)]
pub enum AuditError {
    Io(String),
    Corrupt(String),
    Poisoned,
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(m) => write!(f, "audit io error: {m}"),
            Self::Corrupt(m) => write!(f, "audit journal corrupt: {m}"),
            Self::Poisoned => write!(f, "audit journal poisoned after a write failure"),
        }
    }
}

impl std::error::Error for AuditError {}

pub trait AuditSink: Send + Sync {
    fn record(&self, kind: &str, data: &Value) -> Result<JournalEntry, AuditError>;
}

pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
}

#[derive(Default)]
pub struct ManualClock(AtomicU64);

impl ManualClock {
    pub fn new(ms: u64) -> Self {
        Self(AtomicU64::new(ms))
    }
    pub fn set(&self, ms: u64) {
        self.0.store(ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn entry_hash(prev: &str, seq: u64, ts_ms: u64, kind: &str, data: &Value) -> String {
    let canonical = json!([prev, seq, ts_ms, kind, data]).to_string();
    Sha256::digest(canonical.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn seal(prev: &str, seq: u64, ts_ms: u64, kind: &str, data: &Value) -> JournalEntry {
    let hash = entry_hash(prev, seq, ts_ms, kind, data);
    JournalEntry {
        seq,
        ts_ms,
        kind: kind.into(),
        data: data.clone(),
        prev: prev.into(),
        hash,
    }
}

/// Read every entry; a torn or unparsable line is `Corrupt`.
pub fn read_entries(path: impl AsRef<Path>) -> Result<Vec<JournalEntry>, AuditError> {
    let mut file = File::open(path).map_err(io)?;
    if file.metadata().map_err(io)?.len() > 0 {
        file.seek(SeekFrom::End(-1)).map_err(io)?;
        let mut last = [0];
        file.read_exact(&mut last).map_err(io)?;
        if last != [10] {
            return Err(AuditError::Corrupt("unterminated record".into()));
        }
        file.rewind().map_err(io)?;
    }
    let mut entries = Vec::new();
    for (idx, line) in BufReader::new(file).lines().enumerate() {
        let line = line.map_err(|e| AuditError::Io(e.to_string()))?;
        let entry = serde_json::from_str(&line)
            .map_err(|e| AuditError::Corrupt(format!("line {}: {e}", idx + 1)))?;
        entries.push(entry);
    }
    Ok(entries)
}

/// Verify the whole chain and return the entry count.
pub fn verify_chain(path: impl AsRef<Path>) -> Result<u64, AuditError> {
    verify_entries(&read_entries(path)?)
}

/// Validate the same records that will be replayed.
pub fn verify_entries(entries: &[JournalEntry]) -> Result<u64, AuditError> {
    let (mut prev, mut count) = (GENESIS, 0u64);
    for entry in entries {
        let ok = entry.seq == count + 1
            && entry.prev == prev
            && entry.hash
                == entry_hash(
                    &entry.prev,
                    entry.seq,
                    entry.ts_ms,
                    &entry.kind,
                    &entry.data,
                );
        if !ok {
            return Err(AuditError::Corrupt(format!("seq {}", entry.seq)));
        }
        prev = &entry.hash;
        count += 1;
    }
    Ok(count)
}

struct Head {
    bytes: u64,
    prev: String,
    seq: u64,
    poisoned: bool,
}

fn io(e: std::io::Error) -> AuditError {
    AuditError::Io(e.to_string())
}

pub struct FileJournal {
    file: File,
    path: PathBuf,
    clock: Arc<dyn Clock>,
    head: Mutex<Head>,
}

impl FileJournal {
    /// Open (or create) the journal, verifying the whole existing chain first.
    pub fn open(path: impl AsRef<Path>, clock: Arc<dyn Clock>) -> Result<Self, AuditError> {
        let path = path.as_ref().to_path_buf();
        if path.is_symlink() || (path.exists() && !path.is_file()) {
            return Err(AuditError::Io("expected regular journal".into()));
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&path)
            .map_err(io)?;
        file.try_lock().map_err(|e| AuditError::Io(e.to_string()))?;
        let bytes = file.metadata().map_err(io)?.len();
        let mut entries = read_entries(&path)?;
        let seq = verify_entries(&entries)?;
        let prev = entries
            .pop()
            .map(|e| e.hash)
            .unwrap_or_else(|| GENESIS.into());
        file.sync_all().map_err(io)?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        File::open(parent)
            .and_then(|dir| dir.sync_all())
            .map_err(io)?;
        Ok(Self {
            file,
            path,
            clock,
            head: Mutex::new(Head {
                bytes,
                prev,
                seq,
                poisoned: false,
            }),
        })
    }

    fn append(&self, entry: &JournalEntry, bytes: u64) -> std::io::Result<u64> {
        let mut line = serde_json::to_vec(entry).map_err(std::io::Error::other)?;
        line.push(b'\n');
        use std::os::unix::fs::MetadataExt;
        let current = self.path.symlink_metadata()?;
        let locked = self.file.metadata()?;
        if current.ino() != locked.ino() || current.dev() != locked.dev() || locked.len() != bytes {
            return Err(std::io::Error::other("journal replaced"));
        }
        let mut file = &self.file;
        file.write_all(&line)?;
        file.sync_all()?;
        Ok(bytes + line.len() as u64)
    }
}

impl AuditSink for FileJournal {
    fn record(&self, kind: &str, data: &Value) -> Result<JournalEntry, AuditError> {
        let mut head = self.head.lock().map_err(|_| AuditError::Poisoned)?;
        if head.poisoned {
            return Err(AuditError::Poisoned);
        }
        let entry = seal(&head.prev, head.seq + 1, self.clock.now_ms(), kind, data);
        head.bytes = match self.append(&entry, head.bytes) {
            Ok(n) => n,
            Err(e) => {
                head.poisoned = true;
                return Err(AuditError::Io(e.to_string()));
            }
        };
        head.prev = entry.hash.clone();
        head.seq = entry.seq;
        Ok(entry)
    }
}

/// In-memory journal with the same chain; for tests of dependent crates.
pub struct MemoryJournal {
    clock: Arc<dyn Clock>,
    entries: Mutex<Vec<JournalEntry>>,
}

impl MemoryJournal {
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            entries: Mutex::new(Vec::new()),
        }
    }
    pub fn entries(&self) -> Vec<JournalEntry> {
        self.entries.lock().map(|e| e.clone()).unwrap_or_default()
    }
}

impl AuditSink for MemoryJournal {
    fn record(&self, kind: &str, data: &Value) -> Result<JournalEntry, AuditError> {
        let mut entries = self.entries.lock().map_err(|_| AuditError::Poisoned)?;
        let (prev, seq) = entries
            .last()
            .map(|e| (e.hash.clone(), e.seq))
            .unwrap_or((GENESIS.into(), 0));
        let entry = seal(&prev, seq + 1, self.clock.now_ms(), kind, data);
        entries.push(entry.clone());
        Ok(entry)
    }
}

/// Fault injection wrapper: while failing it records nothing and returns an error.
pub struct FaultyJournal {
    inner: MemoryJournal,
    failing: Mutex<(bool, usize)>,
    fail_kind: Mutex<Option<String>>,
}

impl FaultyJournal {
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            inner: MemoryJournal::new(clock),
            failing: Mutex::new((false, 0)),
            fail_kind: Mutex::new(None),
        }
    }
    pub fn set_failing(&self, on: bool) {
        if let Ok(mut f) = self.failing.lock() {
            f.0 = on;
        }
    }
    pub fn fail_next(&self, n: usize) {
        if let Ok(mut f) = self.failing.lock() {
            f.1 = n;
        }
    }
    /// Fail every record of this kind until cleared with `None`.
    pub fn fail_on_kind(&self, kind: Option<&str>) {
        if let Ok(mut k) = self.fail_kind.lock() {
            *k = kind.map(String::from);
        }
    }
    pub fn entries(&self) -> Vec<JournalEntry> {
        self.inner.entries()
    }
    fn kind_fails(&self, kind: &str) -> bool {
        self.fail_kind
            .lock()
            .map(|k| k.as_deref() == Some(kind))
            .unwrap_or(true)
    }
    fn should_fail(&self) -> bool {
        let Ok(mut f) = self.failing.lock() else {
            return true;
        };
        if f.1 > 0 {
            f.1 -= 1;
            return true;
        }
        f.0
    }
}

impl AuditSink for FaultyJournal {
    fn record(&self, kind: &str, data: &Value) -> Result<JournalEntry, AuditError> {
        if self.kind_fails(kind) || self.should_fail() {
            return Err(AuditError::Io("injected".into()));
        }
        self.inner.record(kind, data)
    }
}
