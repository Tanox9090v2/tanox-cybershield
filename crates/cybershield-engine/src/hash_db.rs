use anyhow::{Context, Result};
use cybershield_common::models::Severity;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::{Arc, RwLock};

const STREAM_BUF_SIZE: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct HashSignature {
    pub sha256: String,
    pub threat_name: String,
    pub severity: Severity,
    pub source: String,
}

#[derive(Debug, Default)]
pub struct HashDatabase {
    entries: RwLock<Arc<HashMap<String, HashSignature>>>,
}

impl HashDatabase {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn load_from_dir(hashes_dir: &Path) -> Result<Self> {
        let db = Self::new();
        db.reload_from_dir(hashes_dir)?;
        Ok(db)
    }

    pub fn reload_from_dir(&self, hashes_dir: &Path) -> Result<usize> {
        let mut map = HashMap::new();
        if hashes_dir.exists() {
            for entry in walkdir::WalkDir::new(hashes_dir)
                .max_depth(3)
                .into_iter()
                .filter_map(|e| e.ok())
            {
                if entry.file_type().is_file() {
                    let ext = entry
                        .path()
                        .extension()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if ext == "txt" || ext == "sha256" || ext == "csv" {
                        let content = std::fs::read_to_string(entry.path()).with_context(|| {
                            format!("Lecture de la base d'empreintes {}", entry.path().display())
                        })?;
                        let fallback_src = entry
                            .file_name()
                            .to_string_lossy()
                            .into_owned();
                        parse_hash_content(&content, &fallback_src, &mut map);
                    }
                }
            }
        }
        let count = map.len();
        if let Ok(mut guard) = self.entries.write() {
            *guard = Arc::new(map);
        }
        Ok(count)
    }

    pub fn insert_memory(&self, sig: HashSignature) {
        if let Ok(mut guard) = self.entries.write() {
            let mut next = (**guard).clone();
            next.insert(sig.sha256.to_ascii_lowercase(), sig);
            *guard = Arc::new(next);
        }
    }

    pub fn lookup(&self, sha256_hex: &str) -> Option<HashSignature> {
        let key = sha256_hex.to_ascii_lowercase();
        let snap = self.entries.read().ok()?.clone();
        snap.get(&key).cloned()
    }

    pub fn count(&self) -> usize {
        self.entries.read().map(|g| g.len()).unwrap_or(0)
    }
}

pub fn parse_hash_content(
    content: &str,
    default_source: &str,
    out: &mut HashMap<String, HashSignature>,
) {
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split('|').collect();
        let candidate = parts[0].trim().trim_matches('"').to_ascii_lowercase();
        if !is_valid_sha256(&candidate) {
            continue;
        }
        let threat_name = parts
            .get(1)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or("Malware.Hash.Known")
            .to_string();
        let severity = parts
            .get(2)
            .map(|s| parse_severity(s.trim()))
            .unwrap_or(Severity::High);
        let source = parts
            .get(3)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or(default_source)
            .to_string();

        out.insert(
            candidate.clone(),
            HashSignature {
                sha256: candidate,
                threat_name,
                severity,
                source,
            },
        );
    }
}

pub fn is_valid_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn parse_severity(s: &str) -> Severity {
    match s.to_ascii_lowercase().as_str() {
        "low" | "faible" => Severity::Low,
        "medium" | "moyenne" => Severity::Medium,
        "critical" | "critique" => Severity::Critical,
        _ => Severity::High,
    }
}

/// Computes SHA-256 of an in-memory byte slice.
pub fn sha256_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Streams a file in 64 KiB chunks to compute SHA-256 without loading the file into RAM.
pub fn sha256_file(path: &Path) -> std::io::Result<(String, u64)> {
    let file = open_shared_read(path)?;
    sha256_reader(file)
}

pub fn sha256_reader<R: Read>(mut reader: R) -> std::io::Result<(String, u64)> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; STREAM_BUF_SIZE];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hex::encode(hasher.finalize()), total))
}

/// Opens a file with full Windows sharing flags (READ | WRITE | DELETE)
/// so locked files are read cleanly whenever possible without disrupting running apps.
pub fn open_shared_read(path: &Path) -> std::io::Result<File> {
    let extended = cybershield_common::sanitize::to_extended_length_path(path);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_SHARE_READ (1) | FILE_SHARE_WRITE (2) | FILE_SHARE_DELETE (4) = 7
        std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0x00000001 | 0x00000002 | 0x00000004)
            .open(&extended)
    }
    #[cfg(not(windows))]
    {
        File::open(&extended)
    }
}
