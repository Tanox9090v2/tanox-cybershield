use chrono::Utc;
use cybershield_common::models::{BehaviorAlert, BehaviorCategory, Severity};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use uuid::Uuid;

pub const RANSOMWARE_FILE_THRESHOLD: usize = 25;
pub const RANSOMWARE_WINDOW_SECS: u64 = 5;
const MAX_STORED_ALERTS: usize = 500;

pub type AlertCallback = Arc<dyn Fn(BehaviorAlert) + Send + Sync>;

struct SlidingWindowState {
    events: VecDeque<(Instant, PathBuf)>,
    last_alert_by_dir: HashMap<String, Instant>,
}

pub struct BehaviorMonitor {
    enabled: Arc<AtomicBool>,
    running: Arc<AtomicBool>,
    alerts: Arc<Mutex<VecDeque<BehaviorAlert>>>,
    window: Arc<Mutex<SlidingWindowState>>,
    tasks_dir_override: Option<PathBuf>,
    callback: Mutex<Option<AlertCallback>>,
}

impl Default for BehaviorMonitor {
    fn default() -> Self {
        Self::new(None)
    }
}

impl BehaviorMonitor {
    pub fn new(tasks_dir_override: Option<PathBuf>) -> Self {
        Self {
            enabled: Arc::new(AtomicBool::new(true)),
            running: Arc::new(AtomicBool::new(false)),
            alerts: Arc::new(Mutex::new(VecDeque::new())),
            window: Arc::new(Mutex::new(SlidingWindowState {
                events: VecDeque::new(),
                last_alert_by_dir: HashMap::new(),
            })),
            tasks_dir_override,
            callback: Mutex::new(None),
        }
    }

    pub fn set_callback(&self, cb: AlertCallback) {
        if let Ok(mut guard) = self.callback.lock() {
            *guard = Some(cb);
        }
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::SeqCst);
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::SeqCst)
    }

    pub fn push_alert(&self, alert: BehaviorAlert) {
        if let Ok(mut guard) = self.alerts.lock() {
            guard.push_front(alert.clone());
            while guard.len() > MAX_STORED_ALERTS {
                guard.pop_back();
            }
        }
        if let Ok(cb_guard) = self.callback.lock() {
            if let Some(cb) = cb_guard.as_ref() {
                cb(alert);
            }
        }
    }

    pub fn list_alerts(&self, limit: usize) -> Vec<BehaviorAlert> {
        let Ok(guard) = self.alerts.lock() else {
            return Vec::new();
        };
        guard.iter().take(limit.max(1)).cloned().collect()
    }

    pub fn alert_count(&self) -> usize {
        self.alerts.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// Feeds a file modification/rename event into the sliding anti-ransomware window.
    /// Triggers `RansomwareMassModify` if >= 25 files are modified/renamed within <= 5 seconds.
    pub fn record_file_event(&self, path: &Path) -> Option<BehaviorAlert> {
        if !self.is_enabled() {
            return None;
        }
        let now = Instant::now();
        let cutoff = now
            .checked_sub(Duration::from_secs(RANSOMWARE_WINDOW_SECS))
            .unwrap_or(now);

        let dir_key = path
            .parent()
            .map(|p| p.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();

        let mut trigger_count = 0usize;
        {
            let Ok(mut st) = self.window.lock() else {
                return None;
            };
            st.events.push_back((now, path.to_path_buf()));
            while let Some((ts, _)) = st.events.front() {
                if *ts < cutoff {
                    st.events.pop_front();
                } else {
                    break;
                }
            }

            // Count distinct paths modified in the sliding window
            let distinct: HashSet<String> = st
                .events
                .iter()
                .map(|(_, p)| p.to_string_lossy().to_ascii_lowercase())
                .collect();

            if distinct.len() >= RANSOMWARE_FILE_THRESHOLD {
                let cooldown_ok = st
                    .last_alert_by_dir
                    .get(&dir_key)
                    .map(|last| now.duration_since(*last) > Duration::from_secs(15))
                    .unwrap_or(true);
                if cooldown_ok {
                    st.last_alert_by_dir.insert(dir_key.clone(), now);
                    trigger_count = distinct.len();
                }
            }
        }

        if trigger_count >= RANSOMWARE_FILE_THRESHOLD {
            let alert = BehaviorAlert {
                id: Uuid::new_v4().to_string(),
                timestamp: Utc::now(),
                category: BehaviorCategory::RansomwareMassModify,
                severity: Severity::Critical,
                title: "Modification massive rapide de fichiers détectée".to_string(),
                description: format!(
                    "{} fichiers modifiés ou renommés en moins de {} secondes dans {}. Activité compatible avec un rançongiciel.",
                    trigger_count, RANSOMWARE_WINDOW_SECS, dir_key
                ),
                process_name: None,
                pid: None,
                target_path: Some(path.to_string_lossy().into_owned()),
            };
            self.push_alert(alert.clone());
            return Some(alert);
        }

        None
    }

    /// Inspects a newly started process for suspicious hidden/encoded PowerShell or
    /// execution directly from Temp/Downloads folders.
    pub fn evaluate_new_process(
        &self,
        pid: u32,
        name: &str,
        exe_path: Option<&str>,
        cmdline: &str,
    ) -> Option<BehaviorAlert> {
        if !self.is_enabled() {
            return None;
        }
        let lower_name = name.to_ascii_lowercase();
        let lower_cmd = cmdline.to_ascii_lowercase();

        if lower_name.contains("powershell") || lower_name.contains("pwsh") {
            let is_hidden = lower_cmd.contains("-windowstyle hidden")
                || lower_cmd.contains("-w hidden")
                || lower_cmd.contains("-win hidden");
            let is_encoded = lower_cmd.contains("-encodedcommand")
                || lower_cmd.contains(" -enc ")
                || lower_cmd.contains(" -e ");
            if is_hidden && is_encoded {
                let alert = BehaviorAlert {
                    id: Uuid::new_v4().to_string(),
                    timestamp: Utc::now(),
                    category: BehaviorCategory::HiddenPowerShell,
                    severity: Severity::High,
                    title: "Exécution PowerShell cachée et encodée détectée".to_string(),
                    description: format!(
                        "Le processus {} (PID {}) a été lancé avec des options d'obfuscation (-WindowStyle Hidden / -EncodedCommand).",
                        name, pid
                    ),
                    process_name: Some(name.to_string()),
                    pid: Some(pid),
                    target_path: exe_path.map(|s| s.to_string()),
                };
                self.push_alert(alert.clone());
                return Some(alert);
            }
        }

        if let Some(exe) = exe_path {
            let lower_exe = exe.to_ascii_lowercase();
            let from_temp_or_dl = lower_exe.contains(r"\appdata\local\temp\")
                || lower_exe.contains(r"\downloads\");
            if from_temp_or_dl {
                // Rely strictly on valid Authenticode signature (never filename substring whitelist!)
                if !crate::pe_analyzer::verify_authenticode_signature(Path::new(exe)) {
                    let alert = BehaviorAlert {
                        id: Uuid::new_v4().to_string(),
                        timestamp: Utc::now(),
                        category: BehaviorCategory::NewProcessSuspicious,
                        severity: Severity::Medium,
                        title: "Nouvel exécutable non signé lancé depuis Temp ou Téléchargements"
                            .to_string(),
                        description: format!(
                            "Le programme non signé '{}' (PID {}) a été exécuté depuis un dossier temporaire ou de téléchargement.",
                            name, pid
                        ),
                        process_name: Some(name.to_string()),
                        pid: Some(pid),
                        target_path: Some(exe.to_string()),
                    };
                    self.push_alert(alert.clone());
                    return Some(alert);
                }
            }
        }

        None
    }

    /// Compares two snapshots of Startup/Run registry values and emits `StartupPersistence`
    /// alerts for any newly added entries.
    pub fn diff_startup_entries(
        &self,
        previous: &HashMap<String, String>,
        current: &HashMap<String, String>,
    ) -> Vec<BehaviorAlert> {
        let mut emitted = Vec::new();
        if !self.is_enabled() {
            return emitted;
        }
        for (key, value) in current {
            if previous.get(key) != Some(value) {
                let alert = BehaviorAlert {
                    id: Uuid::new_v4().to_string(),
                    timestamp: Utc::now(),
                    category: BehaviorCategory::StartupPersistence,
                    severity: Severity::High,
                    title: "Nouvelle entrée détectée au démarrage de Windows".to_string(),
                    description: format!(
                        "Clé de persistance ajoutée ou modifiée : {} = {}",
                        key, value
                    ),
                    process_name: None,
                    pid: None,
                    target_path: Some(key.clone()),
                };
                self.push_alert(alert.clone());
                emitted.push(alert);
            }
        }
        emitted
    }

    /// Compares two snapshots of Scheduled Tasks filenames and emits `ScheduledTaskCreated`
    /// alerts for any new tasks.
    pub fn diff_scheduled_tasks(
        &self,
        previous: &HashSet<String>,
        current: &HashSet<String>,
    ) -> Vec<BehaviorAlert> {
        let mut emitted = Vec::new();
        if !self.is_enabled() {
            return emitted;
        }
        for task in current {
            if !previous.contains(task) {
                let alert = BehaviorAlert {
                    id: Uuid::new_v4().to_string(),
                    timestamp: Utc::now(),
                    category: BehaviorCategory::ScheduledTaskCreated,
                    severity: Severity::Medium,
                    title: "Nouvelle tâche planifiée Windows détectée".to_string(),
                    description: format!("Une nouvelle tâche planifiée a été créée : {}", task),
                    process_name: None,
                    pid: None,
                    target_path: Some(task.clone()),
                };
                self.push_alert(alert.clone());
                emitted.push(alert);
            }
        }
        emitted
    }

    /// Starts lightweight background behavioral monitoring (< 1% idle CPU):
    /// - Process watcher every 4s (only inspects newly seen PIDs)
    /// - Registry Run/RunOnce & Scheduled Tasks watcher every 10s
    pub fn start_background(self: &Arc<Self>) {
        if self.running.swap(true, Ordering::SeqCst) {
            return;
        }
        let monitor = Arc::clone(self);
        let tasks_dir = self
            .tasks_dir_override
            .clone()
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\Tasks"));

        thread::Builder::new()
            .name("tanox-behavior-monitor".to_string())
            .spawn(move || {
                let mut sys = sysinfo::System::new();
                sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
                let mut known_pids: HashSet<u32> =
                    sys.processes().keys().map(|p| p.as_u32()).collect();

                let mut prev_run_entries = read_windows_run_keys();
                let mut prev_tasks = snapshot_dir_files(&tasks_dir);
                let mut tick = 0u64;

                while monitor.running.load(Ordering::SeqCst) {
                    thread::sleep(Duration::from_secs(4));
                    if !monitor.running.load(Ordering::SeqCst) {
                        break;
                    }
                    if !monitor.is_enabled() {
                        continue;
                    }

                    // 1. Check newly spawned PIDs
                    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
                    let mut current_pids = HashSet::new();
                    for (pid, proc_info) in sys.processes() {
                        let pid_u32 = pid.as_u32();
                        current_pids.insert(pid_u32);
                        if !known_pids.contains(&pid_u32) {
                            let name = proc_info.name().to_string_lossy().into_owned();
                            let exe_str = proc_info.exe().map(|p| p.to_string_lossy().into_owned());
                            let cmdline = proc_info
                                .cmd()
                                .iter()
                                .map(|s| s.to_string_lossy())
                                .collect::<Vec<_>>()
                                .join(" ");
                            monitor.evaluate_new_process(
                                pid_u32,
                                &name,
                                exe_str.as_deref(),
                                &cmdline,
                            );
                        }
                    }
                    known_pids = current_pids;

                    // 2. Every ~12s (every 3 ticks), check Registry Run/RunOnce & Scheduled Tasks
                    tick += 1;
                    if tick % 3 == 0 {
                        let cur_run = read_windows_run_keys();
                        monitor.diff_startup_entries(&prev_run_entries, &cur_run);
                        prev_run_entries = cur_run;

                        let cur_tasks = snapshot_dir_files(&tasks_dir);
                        monitor.diff_scheduled_tasks(&prev_tasks, &cur_tasks);
                        prev_tasks = cur_tasks;
                    }
                }
            })
            .ok();
    }

    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
    }
}

pub fn snapshot_dir_files(dir: &Path) -> HashSet<String> {
    let mut set = HashSet::new();
    if !dir.exists() {
        return set;
    }
    for entry in walkdir::WalkDir::new(dir)
        .max_depth(3)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        if entry.file_type().is_file() {
            set.insert(entry.path().to_string_lossy().into_owned());
        }
    }
    set
}

#[cfg(windows)]
pub fn read_windows_run_keys() -> HashMap<String, String> {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        KEY_READ, REG_EXPAND_SZ, REG_SZ,
    };

    let mut out = HashMap::new();
    let targets: &[(HKEY, &str, &str)] = &[
        (
            HKEY_CURRENT_USER,
            "HKCU",
            r"Software\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            HKEY_CURRENT_USER,
            "HKCU",
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
        (
            HKEY_LOCAL_MACHINE,
            "HKLM",
            r"Software\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            HKEY_LOCAL_MACHINE,
            "HKLM",
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
    ];

    for &(hive, hive_label, subkey) in targets {
        let wide_subkey: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
        let mut hkey: HKEY = std::ptr::null_mut();
        let open_res = unsafe {
            RegOpenKeyExW(hive, wide_subkey.as_ptr(), 0, KEY_READ, &mut hkey)
        };
        if open_res != 0 {
            continue;
        }

        let mut idx = 0u32;
        loop {
            let mut name_buf = [0u16; 256];
            let mut name_len = name_buf.len() as u32;
            let mut val_type = 0u32;
            let mut data_buf = [0u8; 2048];
            let mut data_len = data_buf.len() as u32;

            let res = unsafe {
                RegEnumValueW(
                    hkey,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null_mut(),
                    &mut val_type,
                    data_buf.as_mut_ptr(),
                    &mut data_len,
                )
            };
            if res != 0 {
                break;
            }
            idx += 1;

            let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let val_str = if val_type == REG_SZ || val_type == REG_EXPAND_SZ {
                let u16_slice: Vec<u16> = data_buf[..data_len as usize]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .take_while(|&w| w != 0)
                    .collect();
                String::from_utf16_lossy(&u16_slice)
            } else {
                format!("<type:{}>", val_type)
            };
            out.insert(format!("{}\\{}\\{}", hive_label, subkey, name), val_str);
        }

        unsafe {
            RegCloseKey(hkey);
        }
    }

    out
}

#[cfg(not(windows))]
pub fn read_windows_run_keys() -> HashMap<String, String> {
    HashMap::new()
}
