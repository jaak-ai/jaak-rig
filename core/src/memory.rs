//! Read-only access to allowlisted internal notes (for example an Obsidian export).
//! Notes give background only. Nothing here can touch a `ToolGate` or a profile.

use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::profile::MemoryPolicy;
use crate::redact::redact;

#[derive(Clone, Debug, PartialEq)]
pub struct Note {
    pub rel_path: String,
    pub sha256: String,
    pub excerpt: String,
}

#[derive(Debug, PartialEq)]
pub enum MemoryError {
    Io(String),
    Escape(String),
}

impl fmt::Display for MemoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(m) => write!(f, "notes io error: {m}"),
            Self::Escape(p) => write!(f, "note path escapes the allowlisted roots: {p}"),
        }
    }
}

impl std::error::Error for MemoryError {}

pub struct NotesProvider {
    base: PathBuf,
    roots: Vec<String>,
    max_notes: usize,
    max_bytes: usize,
}

fn io(e: std::io::Error) -> MemoryError {
    MemoryError::Io(e.to_string())
}

impl NotesProvider {
    pub fn new(base_dir: impl AsRef<Path>, policy: &MemoryPolicy) -> Self {
        Self {
            base: base_dir.as_ref().to_path_buf(),
            roots: policy.notes_roots.clone(),
            max_notes: policy.max_notes,
            max_bytes: policy.max_bytes_per_note,
        }
    }

    pub fn search(&self, query: &str) -> Result<Vec<Note>, MemoryError> {
        let needle = query.trim().to_lowercase();
        if needle.is_empty() {
            return Ok(Vec::new());
        }
        let base = fs::canonicalize(&self.base).map_err(io)?;
        let mut files = Vec::new();
        let mut budget = 1024usize;
        for root in &self.roots {
            if Path::new(root).file_name() != Some(root.as_ref()) || base.join(root).is_symlink() {
                return Err(MemoryError::Escape(root.clone()));
            }
            Self::collect(&base, &base.join(root), &mut files, &mut budget, 0)?;
        }
        files.sort();
        let mut notes = Vec::new();
        for file in files {
            if notes.len() >= self.max_notes {
                break;
            }
            if let Some(note) = self.read_note(&base, &file, &needle)? {
                notes.push(note);
            }
        }
        Ok(notes)
    }

    fn collect(
        base: &Path,
        dir: &Path,
        out: &mut Vec<PathBuf>,
        budget: &mut usize,
        depth: usize,
    ) -> Result<(), MemoryError> {
        if depth > 8 {
            return Err(MemoryError::Io("max depth".into()));
        }
        let Ok(real) = fs::canonicalize(dir) else {
            return Ok(());
        };
        if !real.starts_with(base) {
            return Err(MemoryError::Escape(dir.display().to_string()));
        }
        for entry in fs::read_dir(&real).map_err(io)? {
            *budget = budget
                .checked_sub(1)
                .ok_or_else(|| MemoryError::Io("scan limit".into()))?;
            let entry = entry.map_err(io)?;
            let path = entry.path();
            if entry.file_type().map_err(io)?.is_symlink() {
                return Err(MemoryError::Escape(path.display().to_string()));
            }
            let target = fs::canonicalize(&path).map_err(io)?;
            if !target.starts_with(base) {
                return Err(MemoryError::Escape(path.display().to_string()));
            }
            if target.is_dir() {
                Self::collect(base, &target, out, budget, depth + 1)?;
            } else if target.extension().is_some_and(|e| e == "md") {
                out.push(target);
            }
        }
        Ok(())
    }

    fn read_note(
        &self,
        base: &Path,
        file: &Path,
        needle: &str,
    ) -> Result<Option<Note>, MemoryError> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let reader = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(file)
            .map_err(io)?;
        let metadata = reader.metadata().map_err(io)?;
        if !metadata.is_file() || metadata.nlink() != 1 {
            return Err(MemoryError::Escape(file.display().to_string()));
        }
        let mut bytes = Vec::new();
        reader
            .take(self.max_bytes as u64)
            .read_to_end(&mut bytes)
            .map_err(io)?;
        let text = String::from_utf8_lossy(&bytes);
        if !text.to_lowercase().contains(needle) {
            return Ok(None);
        }
        let sha = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let rel = file
            .strip_prefix(base)
            .unwrap_or(file)
            .display()
            .to_string();
        Ok(Some(Note {
            rel_path: rel,
            sha256: sha,
            excerpt: redact(&text),
        }))
    }
}
