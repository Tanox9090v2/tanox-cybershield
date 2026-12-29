use cybershield_common::models::Severity;
use flate2::read::GzDecoder;
use std::io::{Cursor, Read};
use std::path::Path;

pub const MAX_ARCHIVE_DEPTH: usize = 5;
pub const MAX_ARCHIVE_ENTRIES: usize = 500;
pub const MAX_TOTAL_UNCOMPRESSED_BYTES: u64 = 32 * 1024 * 1024; // 32 MiB
pub const MAX_COMPRESSION_RATIO: f64 = 100.0;
const RATIO_MIN_UNCOMPRESSED_THRESHOLD: u64 = 64 * 1024; // Avoid flagging tiny 20-byte text files

#[derive(Debug, Clone)]
pub struct ArchiveFinding {
    pub threat_name: String,
    pub severity: Severity,
    pub reason: String,
    pub inner_path: String,
    pub indicators: Vec<String>,
}

#[derive(Default)]
struct ArchiveBudget {
    entries_seen: usize,
    total_uncompressed: u64,
}

pub fn is_supported_archive(virtual_name: &str, data: &[u8]) -> bool {
    let lower = virtual_name.to_ascii_lowercase();
    if lower.ends_with(".zip") || lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        return true;
    }
    // Also detect ZIP magic unless it's an Office OOXML handled by script_macro
    let is_ooxml = lower.ends_with(".docx")
        || lower.ends_with(".xlsx")
        || lower.ends_with(".pptx")
        || lower.ends_with(".docm")
        || lower.ends_with(".xlsm")
        || lower.ends_with(".pptm");
    if !is_ooxml && data.len() >= 4 && &data[..4] == b"PK\x03\x04" {
        return true;
    }
    false
}

/// Safely inspects `.zip` and `.tar.gz` / `.tgz` archives strictly in memory
/// (never extracts to disk) with strict anti-zip-bomb and path-traversal guards.
/// For each safe inner file, invokes `inspect_entry(inner_virtual_path, bytes)` which
/// may return `Some(ArchiveFinding)` if the inner payload is malicious.
pub fn inspect_archive<F>(
    data: &[u8],
    virtual_name: &str,
    inspect_entry: &F,
) -> Option<ArchiveFinding>
where
    F: Fn(&str, &[u8]) -> Option<ArchiveFinding>,
{
    let mut budget = ArchiveBudget::default();
    inspect_archive_recursive(data, virtual_name, 0, &mut budget, inspect_entry)
}

fn inspect_archive_recursive<F>(
    data: &[u8],
    virtual_name: &str,
    depth: usize,
    budget: &mut ArchiveBudget,
    inspect_entry: &F,
) -> Option<ArchiveFinding>
where
    F: Fn(&str, &[u8]) -> Option<ArchiveFinding>,
{
    if depth >= MAX_ARCHIVE_DEPTH {
        return Some(ArchiveFinding {
            threat_name: "Archive.ZipBomb.Suspicious".to_string(),
            severity: Severity::High,
            reason: format!(
                "Profondeur d'archives imbriquées excessive (> {} niveaux) dans {}.",
                MAX_ARCHIVE_DEPTH, virtual_name
            ),
            inner_path: virtual_name.to_string(),
            indicators: vec![format!("Profondeur maximale atteinte ({})", MAX_ARCHIVE_DEPTH)],
        });
    }

    let lower = virtual_name.to_ascii_lowercase();
    if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") || is_gzip_magic(data) {
        return inspect_targz(data, virtual_name, depth, budget, inspect_entry);
    }

    if lower.ends_with(".zip") || (data.len() >= 4 && &data[..4] == b"PK\x03\x04") {
        return inspect_zip(data, virtual_name, depth, budget, inspect_entry);
    }

    None
}

fn is_gzip_magic(data: &[u8]) -> bool {
    data.len() >= 2 && data[0] == 0x1F && data[1] == 0x8B
}

fn inspect_zip<F>(
    data: &[u8],
    virtual_name: &str,
    depth: usize,
    budget: &mut ArchiveBudget,
    inspect_entry: &F,
) -> Option<ArchiveFinding>
where
    F: Fn(&str, &[u8]) -> Option<ArchiveFinding>,
{
    let cursor = Cursor::new(data);
    let Ok(mut archive) = zip::ZipArchive::new(cursor) else {
        return None;
    };

    // Legitimate archives (e.g. LibreOffice icon packs or JARs) can have thousands of benign small files.
    // Cap scanned entries cleanly rather than emitting a false-positive ZipBomb alert on count alone.
    let scan_limit = archive.len().min(MAX_ARCHIVE_ENTRIES);

    for i in 0..scan_limit {
        budget.entries_seen += 1;
        if budget.entries_seen > MAX_ARCHIVE_ENTRIES {
            break;
        }

        let Ok(mut entry) = archive.by_index(i) else {
            continue;
        };

        let entry_name = entry.name().to_string();
        if has_path_traversal(&entry_name) {
            return Some(ArchiveFinding {
                threat_name: "Archive.PathTraversal.Blocked".to_string(),
                severity: Severity::High,
                reason: format!(
                    "Tentative de traversée de chemin (Zip Slip) détectée dans l'archive : '{}'.",
                    entry_name
                ),
                inner_path: format!("{}!/{}", virtual_name, entry_name),
                indicators: vec![format!("Chemin malveillant bloqué : {}", entry_name)],
            });
        }

        if entry.is_dir() {
            continue;
        }

        let declared_uncompressed = entry.size();
        let compressed = entry.compressed_size();

        // Check ratio BEFORE allocating or reading
        if declared_uncompressed >= RATIO_MIN_UNCOMPRESSED_THRESHOLD {
            let ratio = if compressed == 0 {
                f64::INFINITY
            } else {
                declared_uncompressed as f64 / compressed as f64
            };
            if ratio > MAX_COMPRESSION_RATIO {
                return Some(ArchiveFinding {
                    threat_name: "Archive.ZipBomb.Suspicious".to_string(),
                    severity: Severity::High,
                    reason: format!(
                        "Ratio de compression anormal ({:.1}x > {}x) sur '{}' : suspicion de bombe ZIP.",
                        ratio, MAX_COMPRESSION_RATIO, entry_name
                    ),
                    inner_path: format!("{}!/{}", virtual_name, entry_name),
                    indicators: vec![
                        format!("Taille compressée : {} o", compressed),
                        format!("Taille décompressée : {} o", declared_uncompressed),
                        format!("Ratio : {:.1}x", ratio),
                    ],
                });
            }
        }

        if budget.total_uncompressed.saturating_add(declared_uncompressed)
            > MAX_TOTAL_UNCOMPRESSED_BYTES
        {
            let ratio = if compressed == 0 {
                f64::INFINITY
            } else {
                declared_uncompressed as f64 / compressed as f64
            };
            // Only flag as ZipBomb if compression ratio is also suspicious (> 25x); otherwise stop scanning cleanly
            if ratio > 25.0 {
                return Some(ArchiveFinding {
                    threat_name: "Archive.ZipBomb.Suspicious".to_string(),
                    severity: Severity::High,
                    reason: format!(
                        "Taille décompressée excessive (> {} Mo) avec ratio suspect ({:.1}x) dans l'archive.",
                        MAX_TOTAL_UNCOMPRESSED_BYTES / (1024 * 1024),
                        ratio
                    ),
                    inner_path: format!("{}!/{}", virtual_name, entry_name),
                    indicators: vec![format!(
                        "Taille cumulée projetée : {} o (ratio {:.1}x)",
                        budget.total_uncompressed.saturating_add(declared_uncompressed),
                        ratio
                    )],
                });
            }
            break;
        }

        // Read strictly bounded amount even if header lied about size
        let remaining = MAX_TOTAL_UNCOMPRESSED_BYTES.saturating_sub(budget.total_uncompressed);
        let read_cap = remaining.saturating_add(1);
        let mut buf = Vec::new();
        if entry.by_ref().take(read_cap).read_to_end(&mut buf).is_err() {
            continue;
        }

        let actual_len = buf.len() as u64;
        if actual_len > remaining {
            let actual_ratio = if compressed == 0 {
                f64::INFINITY
            } else {
                actual_len as f64 / compressed as f64
            };
            if actual_ratio > 25.0 || actual_len > declared_uncompressed.saturating_mul(2) {
                return Some(ArchiveFinding {
                    threat_name: "Archive.ZipBomb.Suspicious".to_string(),
                    severity: Severity::High,
                    reason: format!(
                        "Décompression dépassant la limite de sécurité de {} Mo sur '{}'.",
                        MAX_TOTAL_UNCOMPRESSED_BYTES / (1024 * 1024),
                        entry_name
                    ),
                    inner_path: format!("{}!/{}", virtual_name, entry_name),
                    indicators: vec!["Dépassement de la limite réelle de décompression".to_string()],
                });
            }
            break;
        }

        if actual_len >= RATIO_MIN_UNCOMPRESSED_THRESHOLD {
            let actual_ratio = if compressed == 0 {
                f64::INFINITY
            } else {
                actual_len as f64 / compressed as f64
            };
            if actual_ratio > MAX_COMPRESSION_RATIO {
                return Some(ArchiveFinding {
                    threat_name: "Archive.ZipBomb.Suspicious".to_string(),
                    severity: Severity::High,
                    reason: format!(
                        "Ratio de compression réel anormal ({:.1}x > {}x) sur '{}'.",
                        actual_ratio, MAX_COMPRESSION_RATIO, entry_name
                    ),
                    inner_path: format!("{}!/{}", virtual_name, entry_name),
                    indicators: vec![format!("Ratio réel : {:.1}x", actual_ratio)],
                });
            }
        }

        budget.total_uncompressed = budget.total_uncompressed.saturating_add(actual_len);
        let inner_vpath = format!("{}!/{}", virtual_name, entry_name);

        if let Some(finding) = inspect_entry(&inner_vpath, &buf) {
            return Some(finding);
        }

        if is_supported_archive(&entry_name, &buf) {
            if let Some(nested) =
                inspect_archive_recursive(&buf, &inner_vpath, depth + 1, budget, inspect_entry)
            {
                return Some(nested);
            }
        }
    }

    None
}

fn inspect_targz<F>(
    data: &[u8],
    virtual_name: &str,
    depth: usize,
    budget: &mut ArchiveBudget,
    inspect_entry: &F,
) -> Option<ArchiveFinding>
where
    F: Fn(&str, &[u8]) -> Option<ArchiveFinding>,
{
    let compressed_len = data.len().max(1) as u64;
    let remaining = MAX_TOTAL_UNCOMPRESSED_BYTES.saturating_sub(budget.total_uncompressed);
    let decoder = GzDecoder::new(Cursor::new(data));
    let mut tar_bytes = Vec::new();
    if decoder
        .take(remaining.saturating_add(1))
        .read_to_end(&mut tar_bytes)
        .is_err()
    {
        return None;
    }

    let decompressed_len = tar_bytes.len() as u64;
    if decompressed_len > remaining {
        return Some(ArchiveFinding {
            threat_name: "Archive.ZipBomb.Suspicious".to_string(),
            severity: Severity::High,
            reason: format!(
                "Archive tar.gz dépassant la limite décompressée de {} Mo.",
                MAX_TOTAL_UNCOMPRESSED_BYTES / (1024 * 1024)
            ),
            inner_path: virtual_name.to_string(),
            indicators: vec!["Décompression gzip excessive".to_string()],
        });
    }

    if decompressed_len >= RATIO_MIN_UNCOMPRESSED_THRESHOLD {
        let ratio = decompressed_len as f64 / compressed_len as f64;
        if ratio > MAX_COMPRESSION_RATIO {
            return Some(ArchiveFinding {
                threat_name: "Archive.ZipBomb.Suspicious".to_string(),
                severity: Severity::High,
                reason: format!(
                    "Ratio de compression gzip anormal ({:.1}x > {}x) dans '{}'.",
                    ratio, MAX_COMPRESSION_RATIO, virtual_name
                ),
                inner_path: virtual_name.to_string(),
                indicators: vec![format!("Ratio gzip : {:.1}x", ratio)],
            });
        }
    }

    budget.total_uncompressed = budget.total_uncompressed.saturating_add(decompressed_len);

    let mut archive = tar::Archive::new(Cursor::new(&tar_bytes));
    let Ok(entries) = archive.entries() else {
        return None;
    };

    for entry_res in entries {
        budget.entries_seen += 1;
        if budget.entries_seen > MAX_ARCHIVE_ENTRIES {
            break;
        }

        let Ok(mut entry) = entry_res else {
            continue;
        };

        let raw_name = entry
            .path_bytes()
            .iter()
            .map(|&b| b as char)
            .collect::<String>();

        if has_path_traversal(&raw_name) {
            return Some(ArchiveFinding {
                threat_name: "Archive.PathTraversal.Blocked".to_string(),
                severity: Severity::High,
                reason: format!(
                    "Traversée de chemin détectée dans l'archive tar.gz : '{}'.",
                    raw_name
                ),
                inner_path: format!("{}!/{}", virtual_name, raw_name),
                indicators: vec![format!("Chemin bloqué : {}", raw_name)],
            });
        }

        if !entry.header().entry_type().is_file() {
            continue;
        }

        let rem = MAX_TOTAL_UNCOMPRESSED_BYTES.saturating_sub(budget.total_uncompressed);
        let mut buf = Vec::new();
        if entry.by_ref().take(rem.saturating_add(1)).read_to_end(&mut buf).is_err() {
            continue;
        }
        if buf.len() as u64 > rem {
            return Some(ArchiveFinding {
                threat_name: "Archive.ZipBomb.Suspicious".to_string(),
                severity: Severity::High,
                reason: "Limite de décompression tar.gz dépassée.".to_string(),
                inner_path: format!("{}!/{}", virtual_name, raw_name),
                indicators: vec!["Taille décompressée excessive".to_string()],
            });
        }

        budget.total_uncompressed = budget.total_uncompressed.saturating_add(buf.len() as u64);
        let inner_vpath = format!("{}!/{}", virtual_name, raw_name);

        if let Some(finding) = inspect_entry(&inner_vpath, &buf) {
            return Some(finding);
        }

        if is_supported_archive(&raw_name, &buf) {
            if let Some(nested) =
                inspect_archive_recursive(&buf, &inner_vpath, depth + 1, budget, inspect_entry)
            {
                return Some(nested);
            }
        }
    }

    None
}

/// Strictly rejects any relative parent traversal (`..`), absolute paths (`/`, `\`),
/// UNC paths, or Windows drive-letter paths (`C:...`).
pub fn has_path_traversal(entry_name: &str) -> bool {
    let normalized = entry_name.replace('\\', "/");
    if normalized.starts_with('/') || normalized.starts_with("//") {
        return true;
    }
    if normalized.len() >= 2 && normalized.as_bytes()[1] == b':' {
        return true;
    }
    if normalized.contains('\0') {
        return true;
    }
    for component in normalized.split('/') {
        if component == ".." {
            return true;
        }
    }
    let p = Path::new(entry_name);
    p.is_absolute()
}
