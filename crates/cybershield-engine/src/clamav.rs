use cybershield_common::config::ClamAvConfig;
use cybershield_common::models::Severity;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const CLAMAV_TIMEOUT_SECS: u64 = 30;

#[derive(Debug, Clone)]
pub struct ClamAvMatch {
    pub threat_name: String,
    pub severity: Severity,
    pub reason: String,
}

/// Optional external ClamAV adapter.
/// Respects GPL v2 completely by only invoking an already-installed `clamdscan.exe` or
/// `clamscan.exe` from a protected Program Files directory as a separate subprocess.
pub struct ClamAvAdapter;

impl ClamAvAdapter {
    fn is_allowed_binary_path(p: &Path) -> bool {
        let Ok(canon) = std::fs::canonicalize(p) else {
            return false;
        };
        let lower = canon.to_string_lossy().to_ascii_lowercase();
        let stripped = lower.strip_prefix(r"\\?\").unwrap_or(&lower);
        let file_name = canon
            .file_name()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        #[cfg(windows)]
        {
            let in_program_files = stripped.starts_with(r"c:\program files\clamav\")
                || stripped.starts_with(r"c:\program files (x86)\clamav\");
            in_program_files && matches!(file_name.as_str(), "clamscan.exe" | "clamdscan.exe")
        }
        #[cfg(not(windows))]
        {
            let in_sys_bin = stripped.starts_with("/usr/bin/")
                || stripped.starts_with("/usr/local/bin/")
                || stripped.starts_with("/opt/homebrew/bin/");
            in_sys_bin && matches!(file_name.as_str(), "clamscan" | "clamdscan")
        }
    }

    pub fn find_binary(cfg: &ClamAvConfig) -> Option<PathBuf> {
        if let Some(custom) = cfg.binary_path.as_deref() {
            let p = PathBuf::from(custom);
            if p.is_file() && Self::is_allowed_binary_path(&p) {
                return Some(p);
            }
        }
        #[cfg(windows)]
        let candidates = [
            r"C:\Program Files\ClamAV\clamdscan.exe",
            r"C:\Program Files\ClamAV\clamscan.exe",
            r"C:\Program Files (x86)\ClamAV\clamscan.exe",
        ];
        #[cfg(not(windows))]
        let candidates = [
            "/usr/bin/clamdscan",
            "/usr/bin/clamscan",
            "/usr/local/bin/clamdscan",
            "/usr/local/bin/clamscan",
            "/opt/homebrew/bin/clamdscan",
            "/opt/homebrew/bin/clamscan",
        ];
        for c in candidates {
            let p = PathBuf::from(c);
            if p.is_file() && Self::is_allowed_binary_path(&p) {
                return Some(p);
            }
        }
        None
    }

    pub fn is_available(cfg: &ClamAvConfig) -> bool {
        Self::find_binary(cfg).is_some()
    }

    pub fn scan_file(cfg: &ClamAvConfig, target: &Path) -> Option<ClamAvMatch> {
        if !cfg.enabled {
            return None;
        }
        let bin = Self::find_binary(cfg)?;
        let canon_target = std::fs::canonicalize(target).ok()?;
        let target_str = canon_target.to_string_lossy();
        let clean_target = target_str.strip_prefix(r"\\?\").unwrap_or(&target_str);
        if clean_target.starts_with('-') {
            return None;
        }

        let mut child = Command::new(bin)
            .arg("--no-summary")
            .arg("--infected")
            .arg("--")
            .arg(clean_target)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;

        let deadline = Instant::now() + Duration::from_secs(CLAMAV_TIMEOUT_SECS);
        loop {
            match child.try_wait() {
                Ok(Some(_status)) => break,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return None;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(_) => {
                    let _ = child.kill();
                    return None;
                }
            }
        }

        let output = child.wait_with_output().ok()?;
        // ClamAV exit code 1 = virus found, 0 = clean, 2 = error
        if output.status.code() == Some(1) {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let sig = stdout
                .lines()
                .next()
                .and_then(|line| line.rsplit_once(':'))
                .map(|(_, rest)| rest.trim().trim_end_matches("FOUND").trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "ClamAV.Malware".to_string());
            return Some(ClamAvMatch {
                threat_name: format!("ClamAV.{}", sig),
                severity: Severity::High,
                reason: format!("Détecté par le moteur externe ClamAV ({}).", sig),
            });
        }

        None
    }
}
