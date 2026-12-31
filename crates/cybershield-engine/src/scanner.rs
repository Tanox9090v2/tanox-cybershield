use crate::archive_guard::{inspect_archive, is_supported_archive, ArchiveFinding};
use crate::clamav::ClamAvAdapter;
use crate::hash_db::{open_shared_read, sha256_bytes, sha256_file, HashDatabase};
use crate::pe_analyzer::analyze_pe;
use crate::quarantine::is_reparse_point;
use crate::script_macro::analyze_script_or_macro;
use crate::yara_engine::YaraEngine;
use chrono::Utc;
use cybershield_common::config::{ClamAvConfig, ExclusionRule};
use cybershield_common::models::{ScanProgress, ScanStatus, ScanType, Severity, ThreatDetection};
use rayon::prelude::*;
use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use uuid::Uuid;

pub const MAX_SCAN_FILE_BYTES: u64 = 100 * 1024 * 1024; // 100 MiB max file size
pub const MAX_IN_MEMORY_CONTENT_SCAN_BYTES: usize = 32 * 1024 * 1024; // 32 MiB for YARA/PE/archive in-memory

#[derive(Debug)]
pub struct ScanControl {
    cancelled: AtomicBool,
    paused: Mutex<bool>,
    pause_cvar: Condvar,
}

impl Default for ScanControl {
    fn default() -> Self {
        Self::new()
    }
}

impl ScanControl {
    pub fn new() -> Self {
        Self {
            cancelled: AtomicBool::new(false),
            paused: Mutex::new(false),
            pause_cvar: Condvar::new(),
        }
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        if let Ok(mut p) = self.paused.lock() {
            *p = false;
            self.pause_cvar.notify_all();
        }
    }

    pub fn pause(&self) {
        if let Ok(mut p) = self.paused.lock() {
            *p = true;
        }
    }

    pub fn resume(&self) {
        if let Ok(mut p) = self.paused.lock() {
            *p = false;
            self.pause_cvar.notify_all();
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub fn is_paused(&self) -> bool {
        self.paused.lock().map(|g| *g).unwrap_or(false)
    }

    /// Blocks cleanly while paused; returns `false` if cancelled.
    pub fn wait_if_paused(&self) -> bool {
        if let Ok(mut p) = self.paused.lock() {
            while *p && !self.is_cancelled() {
                p = match self.pause_cvar.wait(p) {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
            }
        }
        !self.is_cancelled()
    }
}

pub struct ScannerEngine {
    pub yara: Arc<YaraEngine>,
    pub hash_db: Arc<HashDatabase>,
}

impl ScannerEngine {
    pub fn new(yara: Arc<YaraEngine>, hash_db: Arc<HashDatabase>) -> Self {
        Self { yara, hash_db }
    }

    /// Scans raw bytes purely in memory (critical for EICAR tests without ever touching disk!).
    pub fn scan_bytes(
        &self,
        data: &[u8],
        virtual_name: &str,
        exclusions: &[ExclusionRule],
    ) -> Option<ThreatDetection> {
        self.scan_bytes_internal(data, virtual_name, None, exclusions)
    }

    fn scan_bytes_internal(
        &self,
        data: &[u8],
        virtual_name: &str,
        file_path_on_disk: Option<&Path>,
        exclusions: &[ExclusionRule],
    ) -> Option<ThreatDetection> {
        let sha256 = sha256_bytes(data);
        if is_excluded_sha256(&sha256, exclusions) {
            return None;
        }
        let file_size = data.len() as u64;

        // 1. Exact SHA-256 hash database match (highest confidence, overrides Authenticode)
        if let Some(sig) = self.hash_db.lookup(&sha256) {
            return Some(ThreatDetection {
                id: Uuid::new_v4().to_string(),
                detected_at: Utc::now(),
                file_path: virtual_name.to_string(),
                threat_name: sig.threat_name,
                engine: format!("SHA-256 ({})", sig.source),
                severity: sig.severity,
                reason: format!("Empreinte SHA-256 connue dans la base ({}).", sig.source),
                sha256,
                file_size,
                matched_rules: vec![format!("sha256:{}", sig.source)],
                technical_indicators: vec![format!("SHA-256 exact : {}", sha256_short(&sig.sha256))],
                quarantined: false,
            });
        }

        // 2. PE Analysis (also evaluates Authenticode trust for 0 false positives)
        let pe_res = analyze_pe(data, virtual_name, file_path_on_disk);

        // 3. YARA-X rules scan (skip YARA rule definition files so rules never self-match,
        // even inside portable .zip archives; SHA-256 & PE checks above still ran on them)
        let yara_matches = if is_yara_rule_source(virtual_name, data) {
            Vec::new()
        } else {
            self.yara.scan_bytes(data)
        };
        if !yara_matches.is_empty() {
            // If file is validly Authenticode-signed, only flag Critical YARA rules or explicit EICAR
            let relevant: Vec<_> = yara_matches
                .into_iter()
                .filter(|m| {
                    !pe_res.authenticode_trusted
                        || m.severity == Severity::Critical
                        || m.rule_name.contains("EICAR")
                })
                .collect();

            if let Some(top) = relevant.first() {
                let matched_rules: Vec<String> =
                    relevant.iter().map(|m| m.rule_name.clone()).collect();
                let mut indicators = pe_res.indicators.clone();
                for m in &relevant {
                    indicators.push(format!("YARA-X : {} ({})", m.rule_name, m.description));
                }
                return Some(ThreatDetection {
                    id: Uuid::new_v4().to_string(),
                    detected_at: Utc::now(),
                    file_path: virtual_name.to_string(),
                    threat_name: top.threat_name.clone(),
                    engine: "YARA-X".to_string(),
                    severity: top.severity,
                    reason: top.description.clone(),
                    sha256,
                    file_size,
                    matched_rules,
                    technical_indicators: indicators,
                    quarantined: false,
                });
            }
        }

        // 4. PE heuristic finding (already suppressed if Authenticode-trusted)
        if let (Some(threat_name), Some(reason)) = (pe_res.threat_name, pe_res.reason) {
            return Some(ThreatDetection {
                id: Uuid::new_v4().to_string(),
                detected_at: Utc::now(),
                file_path: virtual_name.to_string(),
                threat_name,
                engine: "PE-Heuristic".to_string(),
                severity: pe_res.severity,
                reason,
                sha256,
                file_size,
                matched_rules: vec!["pe_analyzer".to_string()],
                technical_indicators: pe_res.indicators,
                quarantined: false,
            });
        }

        // 5. Script & Office Macro analysis
        if let Some(finding) = analyze_script_or_macro(data, virtual_name) {
            return Some(ThreatDetection {
                id: Uuid::new_v4().to_string(),
                detected_at: Utc::now(),
                file_path: virtual_name.to_string(),
                threat_name: finding.threat_name,
                engine: "Script-Macro".to_string(),
                severity: finding.severity,
                reason: finding.reason,
                sha256,
                file_size,
                matched_rules: vec!["script_macro".to_string()],
                technical_indicators: finding.indicators,
                quarantined: false,
            });
        }

        // 6. Safe Archive Guard (.zip / .tar.gz / .tgz)
        if is_supported_archive(virtual_name, data) {
            let archive_res = inspect_archive(data, virtual_name, &|inner_path, inner_bytes| {
                self.scan_bytes_internal(inner_bytes, inner_path, None, exclusions)
                    .map(|det| ArchiveFinding {
                        threat_name: det.threat_name,
                        severity: det.severity,
                        reason: format!("Dans l'archive ({}) : {}", inner_path, det.reason),
                        inner_path: inner_path.to_string(),
                        indicators: det.technical_indicators,
                    })
            });

            if let Some(af) = archive_res {
                return Some(ThreatDetection {
                    id: Uuid::new_v4().to_string(),
                    detected_at: Utc::now(),
                    file_path: virtual_name.to_string(),
                    threat_name: af.threat_name,
                    engine: "ArchiveGuard".to_string(),
                    severity: af.severity,
                    reason: af.reason,
                    sha256,
                    file_size,
                    matched_rules: vec!["archive_guard".to_string()],
                    technical_indicators: af.indicators,
                    quarantined: false,
                });
            }
        }

        None
    }

    /// Scans a file on disk safely:
    /// - Handles Windows extended-length paths (`\\?\...`)
    /// - Skips reparse points / symlinks
    /// - Opens with `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`
    /// - Gracefully returns `Ok(None)` or `Err` on locked files without panicking
    /// - Respects path, extension, and SHA-256 exclusions
    pub fn scan_file(
        &self,
        path: &Path,
        exclusions: &[ExclusionRule],
        clamav: Option<&ClamAvConfig>,
    ) -> std::io::Result<Option<ThreatDetection>> {
        if is_internal_cybershield_data_file(path) || is_excluded_path_or_ext(path, exclusions) {
            return Ok(None);
        }
        if is_reparse_point(path) {
            return Ok(None);
        }

        let ext_path = cybershield_common::sanitize::to_extended_length_path(path);
        let meta = std::fs::metadata(&ext_path)?;
        if !meta.is_file() {
            return Ok(None);
        }
        let file_size = meta.len();
        if file_size == 0 || file_size > MAX_SCAN_FILE_BYTES {
            return Ok(None);
        }

        let display_path = path.to_string_lossy().into_owned();

        // For large files (> 32 MiB up to 100 MiB), stream SHA-256 without loading all in RAM
        if file_size as usize > MAX_IN_MEMORY_CONTENT_SCAN_BYTES {
            let (sha256, _) = sha256_file(path)?;
            if is_excluded_sha256(&sha256, exclusions) {
                return Ok(None);
            }
            if let Some(sig) = self.hash_db.lookup(&sha256) {
                return Ok(Some(ThreatDetection {
                    id: Uuid::new_v4().to_string(),
                    detected_at: Utc::now(),
                    file_path: display_path,
                    threat_name: sig.threat_name,
                    engine: format!("SHA-256 ({})", sig.source),
                    severity: sig.severity,
                    reason: format!("Empreinte SHA-256 connue dans la base ({}).", sig.source),
                    sha256,
                    file_size,
                    matched_rules: vec![format!("sha256:{}", sig.source)],
                    technical_indicators: vec![format!("SHA-256 exact : {}", sha256_short(&sig.sha256))],
                    quarantined: false,
                }));
            }
            return Ok(None);
        }

        // Read with full Windows share mode (strictly bounded against TOCTOU growth)
        let file = open_shared_read(path)?;
        let mut buf = Vec::with_capacity((file_size as usize).min(1024 * 1024));
        file.take(MAX_IN_MEMORY_CONTENT_SCAN_BYTES as u64 + 1)
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_IN_MEMORY_CONTENT_SCAN_BYTES {
            return Ok(None);
        }

        if let Some(det) = self.scan_bytes_internal(&buf, &display_path, Some(path), exclusions) {
            return Ok(Some(det));
        }

        // Optional ClamAV external subprocess adapter (only when explicitly enabled)
        if let Some(clam_cfg) = clamav {
            if let Some(cm) = ClamAvAdapter::scan_file(clam_cfg, path) {
                let sha256 = sha256_bytes(&buf);
                if !is_excluded_sha256(&sha256, exclusions) {
                    return Ok(Some(ThreatDetection {
                        id: Uuid::new_v4().to_string(),
                        detected_at: Utc::now(),
                        file_path: display_path,
                        threat_name: cm.threat_name,
                        engine: "ClamAV-External".to_string(),
                        severity: cm.severity,
                        reason: cm.reason,
                        sha256,
                        file_size,
                        matched_rules: vec!["clamav".to_string()],
                        technical_indicators: vec!["Moteur optionnel ClamAV".to_string()],
                        quarantined: false,
                    }));
                }
            }
        }

        Ok(None)
    }

    /// Runs a controlled multi-threaded scan (2..=4 threads max to keep host PC responsive).
    pub fn run_scan(
        &self,
        job_id: String,
        scan_type: ScanType,
        custom_targets: Vec<PathBuf>,
        exclusions: Vec<ExclusionRule>,
        clamav: Option<ClamAvConfig>,
        control: Arc<ScanControl>,
        progress: Arc<Mutex<ScanProgress>>,
    ) -> ScanProgress {
        {
            if let Ok(mut p) = progress.lock() {
                *p = ScanProgress {
                    job_id: Some(job_id.clone()),
                    scan_type: Some(scan_type),
                    status: ScanStatus::Running,
                    files_scanned: 0,
                    files_skipped: 0,
                    bytes_scanned: 0,
                    total_estimated: 0,
                    current_file: "Préparation de l'analyse...".to_string(),
                    started_at: Some(Utc::now()),
                    finished_at: None,
                    threats: Vec::new(),
                    error_message: None,
                };
            }
        }

        let roots = resolve_scan_targets(scan_type, &custom_targets);
        let mut candidates = Vec::new();
        let mut seen = HashSet::new();

        for root in roots {
            if control.is_cancelled() {
                break;
            }
            if root.is_file() {
                let key = root.to_string_lossy().to_ascii_lowercase();
                if seen.insert(key) {
                    candidates.push(root);
                }
                continue;
            }
            if !root.exists() {
                continue;
            }

            let walker = walkdir::WalkDir::new(&root)
                .follow_links(false)
                .into_iter()
                .filter_entry(|e| {
                    if is_reparse_point(e.path()) {
                        return false;
                    }
                    !is_excluded_path_or_ext(e.path(), &exclusions)
                });

            for entry in walker.filter_map(|e| e.ok()) {
                if !control.wait_if_paused() {
                    break;
                }
                if entry.file_type().is_file() {
                    let p = entry.into_path();
                    let key = p.to_string_lossy().to_ascii_lowercase();
                    if seen.insert(key) {
                        candidates.push(p);
                    }
                }
            }
        }

        if let Ok(mut p) = progress.lock() {
            p.total_estimated = candidates.len() as u64;
        }

        let threads = std::thread::available_parallelism()
            .map(|n| n.get().clamp(2, 4))
            .unwrap_or(2);

        let files_scanned = AtomicU64::new(0);
        let files_skipped = AtomicU64::new(0);
        let bytes_scanned = AtomicU64::new(0);

        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(|i| format!("tanox-scan-{}", i))
            .build();

        let scan_body = || {
            candidates.par_iter().for_each(|path| {
                if !control.wait_if_paused() {
                    return;
                }
                if control.is_paused() {
                    if let Ok(mut p) = progress.lock() {
                        p.status = ScanStatus::Paused;
                    }
                }

                let file_len = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
                match self.scan_file(path, &exclusions, clamav.as_ref()) {
                    Ok(maybe_threat) => {
                        let done = files_scanned.fetch_add(1, Ordering::Relaxed) + 1;
                        let total_b = bytes_scanned.fetch_add(file_len, Ordering::Relaxed) + file_len;
                        if let Some(threat) = maybe_threat {
                            if let Ok(mut p) = progress.lock() {
                                p.threats.push(threat);
                                p.files_scanned = done;
                                p.bytes_scanned = total_b;
                                p.current_file = path.to_string_lossy().into_owned();
                            }
                        } else if done % 25 == 0 || done == candidates.len() as u64 {
                            if let Ok(mut p) = progress.lock() {
                                p.files_scanned = done;
                                p.bytes_scanned = total_b;
                                p.files_skipped = files_skipped.load(Ordering::Relaxed);
                                p.current_file = path.to_string_lossy().into_owned();
                                if !control.is_paused() && !control.is_cancelled() {
                                    p.status = ScanStatus::Running;
                                }
                            }
                        }
                    }
                    Err(_) => {
                        files_skipped.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        };

        match pool {
            Ok(tp) => tp.install(scan_body),
            Err(_) => scan_body(),
        }

        let final_status = if control.is_cancelled() {
            ScanStatus::Cancelled
        } else {
            ScanStatus::Completed
        };

        let mut snapshot = ScanProgress::default();
        if let Ok(mut p) = progress.lock() {
            p.files_scanned = files_scanned.load(Ordering::Relaxed);
            p.files_skipped = files_skipped.load(Ordering::Relaxed);
            p.bytes_scanned = bytes_scanned.load(Ordering::Relaxed);
            p.status = final_status;
            p.finished_at = Some(Utc::now());
            p.current_file = String::new();
            snapshot = p.clone();
        }
        snapshot
    }
}

pub fn resolve_scan_targets(scan_type: ScanType, custom_targets: &[PathBuf]) -> Vec<PathBuf> {
    match scan_type {
        ScanType::Custom | ScanType::SingleFile => custom_targets.to_vec(),
        ScanType::Usb => {
            if !custom_targets.is_empty() {
                custom_targets.to_vec()
            } else {
                list_removable_drives()
            }
        }
        ScanType::Quick => {
            let mut targets = Vec::new();
            // Active process executable paths
            let mut sys = sysinfo::System::new();
            sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
            for proc_info in sys.processes().values() {
                if let Some(exe) = proc_info.exe() {
                    targets.push(exe.to_path_buf());
                }
            }
            // User sensitive folders (enumerates C:\Users\* so SYSTEM service covers all real user profiles!)
            for base in enumerate_user_profiles() {
                targets.push(base.join("Downloads"));
                targets.push(base.join("Desktop"));
                targets.push(base.join("AppData").join("Local").join("Temp"));
                targets.push(
                    base.join("AppData")
                        .join("Roaming")
                        .join("Microsoft")
                        .join("Windows")
                        .join("Start Menu")
                        .join("Programs")
                        .join("Startup"),
                );
            }
            if let Ok(tmp) = std::env::var("TEMP") {
                targets.push(PathBuf::from(tmp));
            }
            if let Ok(pd) = std::env::var("ProgramData") {
                targets.push(
                    PathBuf::from(pd)
                        .join("Microsoft")
                        .join("Windows")
                        .join("Start Menu")
                        .join("Programs")
                        .join("Startup"),
                );
            }
            targets
        }
        ScanType::Full => {
            if !custom_targets.is_empty() {
                custom_targets.to_vec()
            } else {
                list_fixed_drives()
            }
        }
    }
}

pub fn enumerate_user_profiles() -> Vec<PathBuf> {
    let mut profiles = Vec::new();
    #[cfg(windows)]
    {
        let users_root = Path::new(r"C:\Users");
        if let Ok(entries) = std::fs::read_dir(users_root) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() && !is_reparse_point(&p) {
                    let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                    if !matches!(
                        name.as_str(),
                        "public" | "default" | "default user" | "all users" | "defaultapppool"
                    ) {
                        profiles.push(p);
                    }
                }
            }
        }
        if profiles.is_empty() {
            if let Ok(profile) = std::env::var("USERPROFILE") {
                profiles.push(PathBuf::from(profile));
            }
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(home) = std::env::var("HOME") {
            let p = PathBuf::from(home);
            if p.is_dir() {
                profiles.push(p);
            }
        }
    }
    profiles
}

pub fn is_excluded_path_or_ext(path: &Path, exclusions: &[ExclusionRule]) -> bool {
    let norm_target = normalize_path_for_prefix(path);
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.trim_start_matches('.').to_ascii_lowercase());

    for rule in exclusions {
        match rule {
            ExclusionRule::Path(p) => {
                let trimmed = p.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let norm_rule = normalize_path_for_prefix(Path::new(trimmed));
                if !norm_rule.is_empty() && Path::new(&norm_target).starts_with(Path::new(&norm_rule))
                {
                    return true;
                }
            }
            ExclusionRule::Extension(e) => {
                let norm = e.trim().trim_start_matches('.').to_ascii_lowercase();
                if !norm.is_empty() && ext.as_deref() == Some(norm.as_str()) {
                    return true;
                }
            }
            ExclusionRule::Sha256(_) => {}
        }
    }
    false
}

fn normalize_path_for_prefix(p: &Path) -> String {
    let s = p.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    s.strip_prefix(r"\\?\")
        .unwrap_or(&s)
        .trim_end_matches('\\')
        .to_string()
}

pub fn is_excluded_sha256(sha256: &str, exclusions: &[ExclusionRule]) -> bool {
    let lower = sha256.to_ascii_lowercase();
    exclusions.iter().any(|r| match r {
        ExclusionRule::Sha256(h) => h.trim().eq_ignore_ascii_case(&lower),
        _ => false,
    })
}

fn sha256_short(h: &str) -> &str {
    &h[..h.len().min(16)]
}

#[cfg(windows)]
pub fn list_removable_drives() -> Vec<PathBuf> {
    list_drives_by_type(2) // DRIVE_REMOVABLE = 2
}

#[cfg(windows)]
pub fn list_fixed_drives() -> Vec<PathBuf> {
    list_drives_by_type(3) // DRIVE_FIXED = 3
}

#[cfg(windows)]
fn list_drives_by_type(expected_type: u32) -> Vec<PathBuf> {
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
    let mut out = Vec::new();
    let mask = unsafe { GetLogicalDrives() };
    for i in 0..26u32 {
        if (mask & (1 << i)) != 0 {
            let letter = (b'A' + i as u8) as char;
            let root_str = format!("{}:\\", letter);
            let wide: Vec<u16> = root_str.encode_utf16().chain(std::iter::once(0)).collect();
            let dt = unsafe { GetDriveTypeW(wide.as_ptr()) };
            if dt == expected_type {
                out.push(PathBuf::from(root_str));
            }
        }
    }
    out
}

#[cfg(target_os = "macos")]
pub fn list_removable_drives() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/Volumes") {
        for entry in entries.flatten() {
            let p = entry.path();
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if p.is_dir() && !name.contains("macintosh hd") {
                out.push(p);
            }
        }
    }
    out
}

#[cfg(all(unix, not(target_os = "macos")))]
pub fn list_removable_drives() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let user = std::env::var("USER").unwrap_or_default();
    for base in [
        format!("/media/{}", user),
        format!("/run/media/{}", user),
        "/mnt".to_string(),
    ] {
        if let Ok(entries) = std::fs::read_dir(&base) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    out.push(p);
                }
            }
        }
    }
    out
}

#[cfg(all(not(windows), not(unix)))]
pub fn list_removable_drives() -> Vec<PathBuf> {
    Vec::new()
}

#[cfg(not(windows))]
pub fn list_fixed_drives() -> Vec<PathBuf> {
    vec![PathBuf::from("/")]
}

/// Returns `true` only for Tanox CyberShield's own internal YARA rule files and encrypted
/// quarantine vault files so a full-disk scan never triggers on its own signature database
/// or quarantined artifacts. Ordinary executables in the install directory are still scanned
/// normally (and must never false-positive).
fn is_internal_cybershield_data_file(path: &Path) -> bool {
    let norm = path.to_string_lossy().replace('/', "\\").to_ascii_lowercase();

    // Never scan our own encrypted quarantine vault or internal signature stores
    if norm.contains("\\tanoxcybershield\\quarantine\\")
        || norm.contains("\\tanox-cybershield\\quarantine\\")
        || norm.contains("\\tanoxcybershield\\signatures\\")
        || norm.contains("\\tanox-cybershield\\signatures\\")
    {
        return true;
    }

    // Never scan our own bundled `.yar`/`.yara` rule files shipped next to the running binary
    let is_yar = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("yar") || e.eq_ignore_ascii_case("yara"))
        .unwrap_or(false);
    if is_yar {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let rules_prefix = dir
                    .join("rules")
                    .to_string_lossy()
                    .replace('/', "\\")
                    .to_ascii_lowercase();
                if norm.starts_with(&rules_prefix) {
                    return true;
                }
            }
        }
        if norm.contains("\\tanox cybershield\\rules\\yara\\")
            || norm.contains("\\tanox-cybershield\\rules\\yara\\")
        {
            return true;
        }
    }

    false
}

/// Returns `true` if `virtual_name` has a `.yar`/`.yara` extension and `data` is a UTF-8
/// YARA rule definition (`rule ` + `condition:`), preventing YARA rules from matching themselves
/// (including inside portable `.zip` distributions).
fn is_yara_rule_source(virtual_name: &str, data: &[u8]) -> bool {
    let lower = virtual_name.to_ascii_lowercase();
    if !(lower.ends_with(".yar") || lower.ends_with(".yara")) {
        return false;
    }
    if data.len() > 2 * 1024 * 1024 {
        return false;
    }
    match std::str::from_utf8(data) {
        Ok(text) => text.contains("rule ") && text.contains("condition:"),
        Err(_) => false,
    }
}
