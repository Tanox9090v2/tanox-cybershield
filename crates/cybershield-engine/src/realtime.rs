use crate::behavior::BehaviorMonitor;
use crate::quarantine::QuarantineVault;
use crate::scanner::{list_removable_drives, ScannerEngine};
use chrono::Utc;
use cybershield_common::config::ExclusionRule;
use cybershield_common::models::{BehaviorAlert, BehaviorCategory, Severity, ThreatDetection};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use uuid::Uuid;

pub type RealtimeThreatCallback = Arc<dyn Fn(ThreatDetection) + Send + Sync>;

pub struct RealtimeGuard {
    enabled: Arc<AtomicBool>,
    auto_quarantine: Arc<AtomicBool>,
    running: Arc<AtomicBool>,
    watched_paths: Arc<Mutex<Vec<PathBuf>>>,
    exclusions: Arc<Mutex<Vec<ExclusionRule>>>,
}

impl RealtimeGuard {
    pub fn new(exclusions: Vec<ExclusionRule>) -> Self {
        Self {
            enabled: Arc::new(AtomicBool::new(true)),
            auto_quarantine: Arc::new(AtomicBool::new(true)),
            running: Arc::new(AtomicBool::new(false)),
            watched_paths: Arc::new(Mutex::new(Vec::new())),
            exclusions: Arc::new(Mutex::new(exclusions)),
        }
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::SeqCst);
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::SeqCst)
    }

    pub fn set_auto_quarantine(&self, enabled: bool) {
        self.auto_quarantine.store(enabled, Ordering::SeqCst);
    }

    pub fn update_exclusions(&self, exclusions: Vec<ExclusionRule>) {
        if let Ok(mut g) = self.exclusions.lock() {
            *g = exclusions;
        }
    }

    pub fn watched_paths(&self) -> Vec<String> {
        self.watched_paths
            .lock()
            .map(|v| v.iter().map(|p| p.to_string_lossy().into_owned()).collect())
            .unwrap_or_default()
    }

    /// Starts real-time file monitoring on Downloads, Desktop, Temp, Startup folders
    /// plus `extra_paths`, along with removable USB drive arrival detection.
    pub fn start(
        &self,
        scanner: Arc<ScannerEngine>,
        quarantine: Arc<QuarantineVault>,
        behavior: Arc<BehaviorMonitor>,
        extra_paths: Vec<PathBuf>,
        watch_defaults: bool,
        on_threat: RealtimeThreatCallback,
    ) {
        if self.running.swap(true, Ordering::SeqCst) {
            return;
        }

        let mut dirs = Vec::new();
        if watch_defaults {
            dirs.extend(default_realtime_watch_dirs());
        }
        dirs.extend(extra_paths);

        let mut unique_dirs = Vec::new();
        let mut seen = HashSet::new();
        for d in dirs {
            if d.exists() && d.is_dir() {
                let k = d.to_string_lossy().to_ascii_lowercase();
                if seen.insert(k) {
                    unique_dirs.push(d);
                }
            }
        }

        if let Ok(mut g) = self.watched_paths.lock() {
            *g = unique_dirs.clone();
        }

        // File watcher thread
        let enabled = Arc::clone(&self.enabled);
        let auto_q = Arc::clone(&self.auto_quarantine);
        let running = Arc::clone(&self.running);
        let exclusions = Arc::clone(&self.exclusions);
        let behavior_for_fs = Arc::clone(&behavior);
        let vault_dir_lower = quarantine
            .vault_dir()
            .to_string_lossy()
            .to_ascii_lowercase();

        thread::Builder::new()
            .name("tanox-realtime-fs".to_string())
            .spawn(move || {
                let (tx, rx) = mpsc::channel::<notify::Result<Event>>();
                let Ok(mut watcher): notify::Result<RecommendedWatcher> =
                    notify::recommended_watcher(move |res| {
                        let _ = tx.send(res);
                    })
                else {
                    tracing::error!("Impossible d'initialiser le surveillant temps réel notify");
                    return;
                };

                for dir in &unique_dirs {
                    if let Err(e) = watcher.watch(dir, RecursiveMode::Recursive) {
                        tracing::warn!("Surveillance impossible sur {} : {}", dir.display(), e);
                    }
                }

                let mut recent_scans: HashMap<String, Instant> = HashMap::new();

                while running.load(Ordering::SeqCst) {
                    let event = match rx.recv_timeout(Duration::from_millis(500)) {
                        Ok(Ok(ev)) => ev,
                        Ok(Err(_)) => continue,
                        Err(mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    };

                    if !matches!(
                        event.kind,
                        EventKind::Create(_) | EventKind::Modify(_)
                    ) {
                        continue;
                    }

                    for path in event.paths {
                        let lower = path.to_string_lossy().to_ascii_lowercase();
                        // Never scan our own encrypted quarantine vault or temp restore files!
                        if lower.starts_with(&vault_dir_lower) || lower.ends_with(".tanox_restore.tmp")
                        {
                            continue;
                        }

                        // Always feed behavioral monitor for ransomware mass-modify detection
                        behavior_for_fs.record_file_event(&path);

                        if !enabled.load(Ordering::SeqCst) {
                            continue;
                        }

                        if !path.is_file() {
                            continue;
                        }

                        let now = Instant::now();
                        if let Some(prev) = recent_scans.get(&lower) {
                            if now.duration_since(*prev) < Duration::from_millis(800) {
                                continue;
                            }
                        }
                        recent_scans.insert(lower, now);
                        if recent_scans.len() > 2000 {
                            recent_scans.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(30));
                        }

                        let excl_snap = exclusions.lock().map(|g| g.clone()).unwrap_or_default();
                        if let Ok(Some(mut det)) = scanner.scan_file(&path, &excl_snap, None) {
                            // Never auto-delete! Only move to AES-256-GCM encrypted quarantine if enabled.
                            if auto_q.load(Ordering::SeqCst) {
                                if quarantine
                                    .quarantine_file(
                                        &path,
                                        &det.threat_name,
                                        det.severity,
                                        &det.reason,
                                    )
                                    .is_ok()
                                {
                                    det.quarantined = true;
                                }
                            }
                            on_threat(det);
                        }
                    }
                }
            })
            .ok();

        // Removable USB arrival watcher thread (polls every 3s, negligible CPU)
        let running_usb = Arc::clone(&self.running);
        let enabled_usb = Arc::clone(&self.enabled);
        thread::Builder::new()
            .name("tanox-usb-watcher".to_string())
            .spawn(move || {
                let mut known_drives: HashSet<PathBuf> =
                    list_removable_drives().into_iter().collect();
                while running_usb.load(Ordering::SeqCst) {
                    thread::sleep(Duration::from_secs(3));
                    if !running_usb.load(Ordering::SeqCst) {
                        break;
                    }
                    let current: HashSet<PathBuf> = list_removable_drives().into_iter().collect();
                    if enabled_usb.load(Ordering::SeqCst) {
                        for drive in current.difference(&known_drives) {
                            let drive_str = drive.to_string_lossy().into_owned();
                            behavior.push_alert(BehaviorAlert {
                                id: Uuid::new_v4().to_string(),
                                timestamp: Utc::now(),
                                category: BehaviorCategory::UsbDeviceConnected,
                                severity: Severity::Low,
                                title: format!("Support amovible USB détecté ({})", drive_str),
                                description: format!(
                                    "Un périphérique amovible a été connecté sur {}. Vous pouvez lancer une analyse clé USB dédiée.",
                                    drive_str
                                ),
                                process_name: None,
                                pid: None,
                                target_path: Some(drive_str),
                            });
                        }
                    }
                    known_drives = current;
                }
            })
            .ok();
    }

    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
    }
}

pub fn default_realtime_watch_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    #[cfg(windows)]
    {
        for base in crate::scanner::enumerate_user_profiles() {
            dirs.push(base.join("Downloads"));
            dirs.push(base.join("Desktop"));
            dirs.push(base.join("AppData").join("Local").join("Temp"));
            dirs.push(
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
            let tp = PathBuf::from(tmp);
            if !dirs.contains(&tp) {
                dirs.push(tp);
            }
        }
        if let Ok(pd) = std::env::var("ProgramData") {
            dirs.push(
                PathBuf::from(pd)
                    .join("Microsoft")
                    .join("Windows")
                    .join("Start Menu")
                    .join("Programs")
                    .join("Startup"),
            );
        }
    }
    #[cfg(not(windows))]
    {
        for base in crate::scanner::enumerate_user_profiles() {
            dirs.push(base.join("Downloads"));
            dirs.push(base.join("Desktop"));
            #[cfg(target_os = "macos")]
            dirs.push(base.join("Library").join("LaunchAgents"));
            #[cfg(not(target_os = "macos"))]
            dirs.push(base.join(".config").join("autostart"));
        }
        dirs.push(PathBuf::from("/tmp"));
    }
    dirs
}
