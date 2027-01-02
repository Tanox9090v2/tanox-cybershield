use anyhow::{Context, Result};
use chrono::{Duration, Utc};
use cybershield_common::config::AppConfig;
use cybershield_common::dpapi::{self, DpapiScope};
use cybershield_common::ipc::{IpcPayload, IpcRequest, IpcResponse};
use cybershield_common::models::{
    AppUpdateInfo, PauseDuration, ProtectionModule, ScanProgress, ScanStatus, ScanType,
    ServiceStatus, Severity,
};
use cybershield_common::{APP_VERSION, HONEST_LIMITATIONS_FR};
use cybershield_engine::ai_advisor;
use cybershield_engine::app_updater;
use cybershield_engine::behavior::BehaviorMonitor;
use cybershield_engine::clamav::ClamAvAdapter;
use cybershield_engine::quarantine::QuarantineVault;
use cybershield_engine::realtime::RealtimeGuard;
use cybershield_engine::report::{self, HistoryLog};
use cybershield_engine::scanner::ScanControl;
use cybershield_engine::updater::SignatureUpdater;
use cybershield_engine::EngineBundle;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use uuid::Uuid;

pub struct ServiceOptions {
    pub data_dir: PathBuf,
    pub rules_dir: PathBuf,
    pub pipe_name: String,
    pub running_as_service: bool,
    pub enforce_admin: bool,
    pub dpapi_scope: DpapiScope,
    pub watch_defaults: bool,
    pub extra_watch_dirs: Vec<PathBuf>,
}

pub struct ServiceState {
    #[allow(dead_code)]
    pub data_dir: PathBuf,
    pub config_path: PathBuf,
    pub running_as_service: bool,
    pub enforce_admin: bool,
    pub dpapi_scope: DpapiScope,
    pub config: RwLock<AppConfig>,
    pub engine: Arc<EngineBundle>,
    pub quarantine: Arc<QuarantineVault>,
    pub behavior: Arc<BehaviorMonitor>,
    pub realtime: Arc<RealtimeGuard>,
    pub updater: Arc<SignatureUpdater>,
    pub history: Arc<HistoryLog>,
    pub scan_progress: Arc<Mutex<ScanProgress>>,
    pub scan_control: Mutex<Option<Arc<ScanControl>>>,
    pub app_update: RwLock<Option<AppUpdateInfo>>,
    sys_metrics: Mutex<sysinfo::System>,
}

fn matching_ai_key(cfg: &AppConfig, target: &str) -> Option<String> {
    use cybershield_common::sanitize::parse_http_authority;
    if parse_http_authority(&cfg.ai.endpoint_url)? != parse_http_authority(target)? {
        return None;
    }
    cfg.ai.encrypted_api_key_b64.clone()
}

// Serialize the read/modify/save cycle. A rejected write must not change the
// running protection or make the UI report success.
fn persist_change(
    config: &RwLock<AppConfig>,
    path: &Path,
    edit: impl FnOnce(&mut AppConfig),
) -> std::io::Result<()> {
    let mut current = config.write().map_err(|_| std::io::Error::other("Configuration indisponible"))?;
    let mut next = current.clone();
    edit(&mut next);
    next.save_atomic(path)?;
    *current = next;
    Ok(())
}

impl ServiceState {
    pub fn initialize(opts: &ServiceOptions) -> Result<Arc<Self>> {
        std::fs::create_dir_all(&opts.data_dir)
            .with_context(|| format!("Création data_dir {}", opts.data_dir.display()))?;

        let config_path = opts.data_dir.join("config.json");
        let mut cfg = AppConfig::load_or_default(&config_path);

        // Reset `pause_until_reboot` on service startup so protection resumes after reboot
        if cfg.protection.pause_until_reboot {
            cfg.protection.pause_until_reboot = false;
            cfg.protection.pause_until = None;
            cfg.protection.paused_modules.clear();
            let _ = cfg.save_atomic(&config_path);
        }

        let updater = Arc::new(SignatureUpdater::new(&opts.data_dir, &opts.rules_dir)?);
        let engine = Arc::new(EngineBundle::load_from_rules_dir(&updater.active_dir())?);
        let quarantine = Arc::new(QuarantineVault::open(&opts.data_dir, opts.dpapi_scope)?);
        let behavior = Arc::new(BehaviorMonitor::new(None));
        let realtime = Arc::new(RealtimeGuard::new(cfg.exclusions.clone()));
        let history = Arc::new(HistoryLog::open(&opts.data_dir)?);

        // Hook behavior alerts into persistent history log
        let hist_for_beh = Arc::clone(&history);
        behavior.set_callback(Arc::new(move |alert| {
            hist_for_beh.append(
                "comportement",
                alert.severity,
                &alert.title,
                Some(alert.description.clone()),
            );
        }));

        let state = Arc::new(Self {
            data_dir: opts.data_dir.clone(),
            config_path,
            running_as_service: opts.running_as_service,
            enforce_admin: opts.enforce_admin,
            dpapi_scope: opts.dpapi_scope,
            config: RwLock::new(cfg),
            engine,
            quarantine,
            behavior,
            realtime,
            updater,
            history,
            scan_progress: Arc::new(Mutex::new(ScanProgress::default())),
            scan_control: Mutex::new(None),
            app_update: RwLock::new(None),
            sys_metrics: Mutex::new(sysinfo::System::new()),
        });

        state.sync_protection_flags();

        // Start background monitoring
        state.behavior.start_background();
        let hist_for_rt = Arc::clone(&state.history);
        state.realtime.start(
            Arc::clone(&state.engine.scanner),
            Arc::clone(&state.quarantine),
            Arc::clone(&state.behavior),
            opts.extra_watch_dirs.clone(),
            opts.watch_defaults,
            Arc::new(move |det| {
                let action = if det.quarantined {
                    "mis en quarantaine chiffrée"
                } else {
                    "détecté (alerte)"
                };
                hist_for_rt.append(
                    "temps_reel",
                    det.severity,
                    &format!("{} — {} ({})", det.threat_name, det.file_path, action),
                    Some(det.reason.clone()),
                );
            }),
        );

        state.history.append(
            "service",
            Severity::Low,
            "Service Tanox CyberShield démarré.",
            Some(format!(
                "YARA-X : {} règles, SHA-256 : {} empreintes",
                state.engine.yara.rule_count(),
                state.engine.hash_db.count()
            )),
        );

        Ok(state)
    }

    pub fn shutdown(&self) {
        self.realtime.stop();
        self.behavior.stop();
        if let Ok(g) = self.scan_control.lock() {
            if let Some(ctrl) = g.as_ref() {
                ctrl.cancel();
            }
        }
    }

    pub fn sync_protection_flags(&self) {
        let Ok(cfg) = self.config.read() else {
            return;
        };
        let rt_paused = cfg
            .protection
            .paused_modules
            .contains(&ProtectionModule::Realtime);
        let beh_paused = cfg
            .protection
            .paused_modules
            .contains(&ProtectionModule::Behavior);

        self.realtime
            .set_enabled(cfg.protection.realtime_enabled && !rt_paused);
        self.behavior
            .set_enabled(cfg.protection.behavior_enabled && !beh_paused);
        self.realtime.update_exclusions(cfg.exclusions.clone());
    }

    pub fn check_pause_expiration(&self) {
        let mut expired = false;
        if let Ok(mut cfg) = self.config.write() {
            if let Some(until) = cfg.protection.pause_until {
                if Utc::now() >= until {
                    cfg.protection.pause_until = None;
                    cfg.protection.paused_modules.clear();
                    let _ = cfg.save_atomic(&self.config_path);
                    expired = true;
                }
            }
        }
        if expired {
            self.sync_protection_flags();
            self.history.append(
                "protection",
                Severity::Low,
                "Pause temporaire expirée : protection réactivée automatiquement.",
                None,
            );
        }
    }

    pub fn build_status(&self, caller_is_admin: bool) -> ServiceStatus {
        let cfg = self.config.read().map(|g| g.clone()).unwrap_or_default();
        let scan_status = self
            .scan_progress
            .lock()
            .map(|p| p.status)
            .unwrap_or(ScanStatus::Idle);

        let (cpu_percent, memory_mb) = {
            if let Ok(mut sys) = self.sys_metrics.lock() {
                let pid = sysinfo::Pid::from_u32(std::process::id());
                sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[pid]), true);
                if let Some(proc_info) = sys.process(pid) {
                    (
                        proc_info.cpu_usage(),
                        proc_info.memory() as f32 / (1024.0 * 1024.0),
                    )
                } else {
                    (0.0, 0.0)
                }
            } else {
                (0.0, 0.0)
            }
        };

        let web_paused = cfg
            .protection
            .paused_modules
            .contains(&ProtectionModule::WebLocal);

        ServiceStatus {
            app_version: APP_VERSION.to_string(),
            running_as_service: self.running_as_service,
            caller_is_admin,
            realtime_active: self.realtime.is_enabled(),
            behavior_active: self.behavior.is_enabled(),
            web_local_active: cfg.protection.web_local_enabled && !web_paused,
            ai_enabled: cfg.ai.enabled,
            game_mode: cfg.game_mode,
            paused_modules: cfg.protection.paused_modules.clone(),
            pause_until: cfg.protection.pause_until,
            pause_until_reboot: cfg.protection.pause_until_reboot,
            quarantine_count: self.quarantine.count(),
            behavior_alert_count: self.behavior.alert_count(),
            signature_db: self
                .updater
                .status(&self.engine.yara, &self.engine.hash_db),
            scan_status,
            cpu_percent,
            memory_mb,
            watched_paths: self.realtime.watched_paths(),
            clamav_available: ClamAvAdapter::is_available(&cfg.clamav),
            limitations_notice: HONEST_LIMITATIONS_FR.to_string(),
            app_update: self.app_update.read().ok().and_then(|g| g.clone()),
        }
    }

    pub fn check_app_update_now(&self) -> Result<AppUpdateInfo> {
        let mut info = app_updater::check_for_app_update(APP_VERSION)?;
        if let Ok(mut guard) = self.app_update.write() {
            if let Some(prev) = guard.as_ref() {
                if prev.latest_version == info.latest_version {
                    if let (Some(path), Some(expected)) = (
                        prev.downloaded_installer_path.as_ref(),
                        info.expected_sha256.as_deref(),
                    ) {
                        if let Ok((actual, _)) =
                            cybershield_engine::hash_db::sha256_file(Path::new(path))
                        {
                            if actual.eq_ignore_ascii_case(expected) {
                                info.downloaded_installer_path = Some(path.clone());
                            }
                        }
                    }
                }
            }
            *guard = Some(info.clone());
        }
        Ok(info)
    }

    pub fn start_scan_job(&self, scan_type: ScanType, targets: Vec<String>) -> ScanProgress {
        // Cancel previous running scan if any
        if let Ok(mut ctrl_guard) = self.scan_control.lock() {
            if let Some(prev) = ctrl_guard.take() {
                prev.cancel();
            }
            let new_ctrl = Arc::new(ScanControl::new());
            *ctrl_guard = Some(Arc::clone(&new_ctrl));

            let job_id = Uuid::new_v4().to_string();
            let cfg = self.config.read().map(|g| g.clone()).unwrap_or_default();
            let custom_paths: Vec<PathBuf> = targets.into_iter().map(PathBuf::from).collect();
            let scanner = Arc::clone(&self.engine.scanner);
            let progress = Arc::clone(&self.scan_progress);
            let history = Arc::clone(&self.history);
            let clamav = Some(cfg.clamav.clone());
            let exclusions = cfg.exclusions.clone();

            {
                if let Ok(mut p) = progress.lock() {
                    *p = ScanProgress {
                        job_id: Some(job_id.clone()),
                        scan_type: Some(scan_type),
                        status: ScanStatus::Running,
                        started_at: Some(Utc::now()),
                        current_file: "Démarrage de l'analyse...".to_string(),
                        ..ScanProgress::default()
                    };
                }
            }

            history.append(
                "analyse",
                Severity::Low,
                &format!("{} démarrée", scan_type.label_fr()),
                None,
            );

            std::thread::Builder::new()
                .name("tanox-scan-job".to_string())
                .spawn(move || {
                    let final_prog = scanner.run_scan(
                        job_id,
                        scan_type,
                        custom_paths,
                        exclusions,
                        clamav,
                        new_ctrl,
                        progress,
                    );
                    let sev = if final_prog.threats.is_empty() {
                        Severity::Low
                    } else {
                        Severity::High
                    };
                    history.append(
                        "analyse",
                        sev,
                        &format!(
                            "{} terminée : {} fichier(s) analysé(s), {} menace(s) détectée(s)",
                            scan_type.label_fr(),
                            final_prog.files_scanned,
                            final_prog.threats.len()
                        ),
                        None,
                    );
                })
                .ok();
        }

        self.scan_progress
            .lock()
            .map(|p| p.clone())
            .unwrap_or_default()
    }

    pub fn handle_request(&self, req: IpcRequest, caller_is_admin: bool) -> IpcResponse {
        if self.enforce_admin && req.requires_admin() && !caller_is_admin {
            return IpcResponse::Error {
                code: "ADMIN_REQUIRED".to_string(),
                message: "Confirmation administrateur requise pour cette action.".to_string(),
            };
        }

        match req {
            IpcRequest::Ping => IpcResponse::Ok {
                data: IpcPayload::Pong {
                    version: APP_VERSION.to_string(),
                },
            },
            IpcRequest::GetStatus => IpcResponse::Ok {
                data: IpcPayload::Status(self.build_status(caller_is_admin)),
            },
            IpcRequest::GetConfig => {
                let cfg = self
                    .config
                    .read()
                    .map(|g| g.sanitized_for_ui())
                    .unwrap_or_default();
                IpcResponse::Ok {
                    data: IpcPayload::Config(cfg),
                }
            }
            IpcRequest::StartScan { scan_type, targets } => {
                let progress = self.start_scan_job(scan_type, targets);
                IpcResponse::Ok {
                    data: IpcPayload::ScanProgress(progress),
                }
            }
            IpcRequest::PauseScan => {
                if let Ok(g) = self.scan_control.lock() {
                    if let Some(ctrl) = g.as_ref() {
                        ctrl.pause();
                    }
                }
                if let Ok(mut p) = self.scan_progress.lock() {
                    if p.status == ScanStatus::Running {
                        p.status = ScanStatus::Paused;
                    }
                }
                IpcResponse::Ok {
                    data: IpcPayload::Ack {
                        message: "Analyse mise en pause.".to_string(),
                    },
                }
            }
            IpcRequest::ResumeScan => {
                if let Ok(g) = self.scan_control.lock() {
                    if let Some(ctrl) = g.as_ref() {
                        ctrl.resume();
                    }
                }
                if let Ok(mut p) = self.scan_progress.lock() {
                    if p.status == ScanStatus::Paused {
                        p.status = ScanStatus::Running;
                    }
                }
                IpcResponse::Ok {
                    data: IpcPayload::Ack {
                        message: "Analyse reprise.".to_string(),
                    },
                }
            }
            IpcRequest::StopScan => {
                if let Ok(g) = self.scan_control.lock() {
                    if let Some(ctrl) = g.as_ref() {
                        ctrl.cancel();
                    }
                }
                IpcResponse::Ok {
                    data: IpcPayload::Ack {
                        message: "Arrêt de l'analyse demandé.".to_string(),
                    },
                }
            }
            IpcRequest::GetScanProgress => {
                let snap = self
                    .scan_progress
                    .lock()
                    .map(|p| p.clone())
                    .unwrap_or_default();
                IpcResponse::Ok {
                    data: IpcPayload::ScanProgress(snap),
                }
            }
            IpcRequest::ScanSingleFile { file_path } => {
                let cfg = self.config.read().map(|g| g.clone()).unwrap_or_default();
                match self.engine.scanner.scan_file(
                    Path::new(&file_path),
                    &cfg.exclusions,
                    Some(&cfg.clamav),
                ) {
                    Ok(det) => IpcResponse::Ok {
                        data: IpcPayload::SingleScanResult(det),
                    },
                    Err(e) => IpcResponse::Error {
                        code: "SCAN_FAILED".to_string(),
                        message: format!("Impossible d'analyser le fichier : {}", e),
                    },
                }
            }
            IpcRequest::ListQuarantine => match self.quarantine.list() {
                Ok(items) => IpcResponse::Ok {
                    data: IpcPayload::QuarantineList(items),
                },
                Err(e) => IpcResponse::Error {
                    code: "QUARANTINE_ERROR".to_string(),
                    message: e.to_string(),
                },
            },
            IpcRequest::QuarantineFile {
                file_path,
                threat_name,
                severity,
                reason,
            } => match self.quarantine.quarantine_file(
                Path::new(&file_path),
                &threat_name,
                severity,
                &reason,
            ) {
                Ok(entry) => {
                    self.history.append(
                        "quarantaine",
                        severity,
                        &format!("Fichier isolé en quarantaine chiffrée : {}", entry.file_name),
                        Some(entry.original_path.clone()),
                    );
                    IpcResponse::Ok {
                        data: IpcPayload::QuarantineItem(entry),
                    }
                }
                Err(e) => IpcResponse::Error {
                    code: "QUARANTINE_FAILED".to_string(),
                    message: e.to_string(),
                },
            },
            IpcRequest::ListBehaviorAlerts { limit } => IpcResponse::Ok {
                data: IpcPayload::BehaviorAlerts(self.behavior.list_alerts(limit)),
            },
            IpcRequest::ListHistory { limit } => IpcResponse::Ok {
                data: IpcPayload::History(self.history.list_recent(limit)),
            },
            IpcRequest::ExportReport { format } => {
                let status = self.build_status(caller_is_admin);
                let scan = self
                    .scan_progress
                    .lock()
                    .map(|p| p.clone())
                    .unwrap_or_default();
                let q = self.quarantine.list().unwrap_or_default();
                let alerts = self.behavior.list_alerts(200);
                let hist = self.history.list_recent(200);
                match report::render_report_string(format, &status, &scan, &q, &alerts, &hist) {
                    Ok(content) => IpcResponse::Ok {
                        data: IpcPayload::ReportContent { format, content },
                    },
                    Err(e) => IpcResponse::Error {
                        code: "EXPORT_FAILED".to_string(),
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::DetectLocalAiServers => IpcResponse::Ok {
                data: IpcPayload::DetectedAiServers(ai_advisor::detect_local_servers()),
            },
            IpcRequest::ListAiModels {
                provider,
                endpoint_url,
                api_key_override,
            } => {
                let key = self.resolve_ai_key(api_key_override, &endpoint_url);
                match ai_advisor::list_models(provider, &endpoint_url, key.as_deref()) {
                    Ok(models) => IpcResponse::Ok {
                        data: IpcPayload::AiModels(models),
                    },
                    Err(e) => IpcResponse::Error {
                        code: "AI_LIST_FAILED".to_string(),
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::TestAiConnection {
                provider,
                endpoint_url,
                model,
                api_key_override,
            } => {
                let key = self.resolve_ai_key(api_key_override, &endpoint_url);
                let res =
                    ai_advisor::test_connection(provider, &endpoint_url, &model, key.as_deref());
                IpcResponse::Ok {
                    data: IpcPayload::AiTest(res),
                }
            }
            IpcRequest::BuildAiPayloadPreview { threat } => {
                let cfg = self.config.read().map(|g| g.clone()).unwrap_or_default();
                let preview = ai_advisor::build_payload_preview(&cfg.ai, &threat);
                IpcResponse::Ok {
                    data: IpcPayload::AiPreview(preview),
                }
            }
            IpcRequest::ExplainThreatWithAi {
                threat,
                user_confirmed_remote,
            } => {
                let cfg = self.config.read().map(|g| g.clone()).unwrap_or_default();
                match ai_advisor::explain_threat(&cfg.ai, &threat, user_confirmed_remote) {
                    Ok(expl) => IpcResponse::Ok {
                        data: IpcPayload::AiExplanation(expl),
                    },
                    Err(e) => {
                        let msg = e.to_string();
                        let code = if msg.contains("REMOTE_CONFIRMATION_REQUIRED") {
                            "REMOTE_CONFIRMATION_REQUIRED"
                        } else {
                            "AI_EXPLAIN_FAILED"
                        };
                        IpcResponse::Error {
                            code: code.to_string(),
                            message: msg,
                        }
                    }
                }
            }
            IpcRequest::CheckAppUpdate => match self.check_app_update_now() {
                Ok(info) => IpcResponse::Ok {
                    data: IpcPayload::AppUpdate(info),
                },
                Err(e) => IpcResponse::Error {
                    code: "APP_UPDATE_CHECK_FAILED".to_string(),
                    message: e.to_string(),
                },
            },

            // ---- Privileged commands ----
            IpcRequest::SetModuleEnabled { module, enabled } => {
                if let Err(err) = self.change_config(|cfg| {
                    match module {
                        ProtectionModule::Realtime => cfg.protection.realtime_enabled = enabled,
                        ProtectionModule::Behavior => cfg.protection.behavior_enabled = enabled,
                        ProtectionModule::WebLocal => cfg.protection.web_local_enabled = enabled,
                        ProtectionModule::Ai => cfg.ai.enabled = enabled,
                    }
                    if enabled {
                        cfg.protection.paused_modules.retain(|m| *m != module);
                        if cfg.protection.paused_modules.is_empty() {
                            cfg.protection.pause_until = None;
                            cfg.protection.pause_until_reboot = false;
                        }
                    }
                }) {
                    return err;
                }
                self.sync_protection_flags();
                self.history.append(
                    "protection",
                    if enabled { Severity::Low } else { Severity::Medium },
                    &format!(
                        "{} : {}",
                        module.label_fr(),
                        if enabled { "activé" } else { "désactivé" }
                    ),
                    None,
                );
                IpcResponse::Ok {
                    data: IpcPayload::Status(self.build_status(caller_is_admin)),
                }
            }
            IpcRequest::PauseProtection { duration, modules } => {
                let target_mods = if modules.is_empty() {
                    vec![
                        ProtectionModule::Realtime,
                        ProtectionModule::Behavior,
                        ProtectionModule::WebLocal,
                    ]
                } else {
                    modules
                };

                if let Err(err) = self.change_config(|cfg| {
                    cfg.protection.paused_modules = target_mods;
                    match duration {
                        PauseDuration::Minutes15 => {
                            cfg.protection.pause_until = Some(Utc::now() + Duration::minutes(15));
                            cfg.protection.pause_until_reboot = false;
                        }
                        PauseDuration::Hour1 => {
                            cfg.protection.pause_until = Some(Utc::now() + Duration::hours(1));
                            cfg.protection.pause_until_reboot = false;
                        }
                        PauseDuration::UntilReboot => {
                            cfg.protection.pause_until = None;
                            cfg.protection.pause_until_reboot = true;
                        }
                    }
                }) {
                    return err;
                }
                self.sync_protection_flags();
                self.history.append(
                    "protection",
                    Severity::Medium,
                    &format!("Protection mise en pause ({}).", duration.label_fr()),
                    None,
                );
                IpcResponse::Ok {
                    data: IpcPayload::Status(self.build_status(caller_is_admin)),
                }
            }
            IpcRequest::ResumeProtection => {
                if let Err(err) = self.change_config(|cfg| {
                    cfg.protection.pause_until = None;
                    cfg.protection.pause_until_reboot = false;
                    cfg.protection.paused_modules.clear();
                }) {
                    return err;
                }
                self.sync_protection_flags();
                self.history.append(
                    "protection",
                    Severity::Low,
                    "Protection réactivée manuellement.",
                    None,
                );
                IpcResponse::Ok {
                    data: IpcPayload::Status(self.build_status(caller_is_admin)),
                }
            }
            IpcRequest::RestoreQuarantine { id } => match self.quarantine.restore(&id) {
                Ok(entry) => {
                    self.history.append(
                        "quarantaine",
                        Severity::Medium,
                        &format!("Fichier restauré depuis la quarantaine : {}", entry.original_path),
                        None,
                    );
                    IpcResponse::Ok {
                        data: IpcPayload::QuarantineItem(entry),
                    }
                }
                Err(e) => IpcResponse::Error {
                    code: "RESTORE_FAILED".to_string(),
                    message: e.to_string(),
                },
            },
            IpcRequest::DeleteQuarantineConfirmed { id, confirm_token } => {
                match self.quarantine.delete_confirmed(&id, &confirm_token) {
                    Ok(entry) => {
                        self.history.append(
                            "quarantaine",
                            Severity::Medium,
                            &format!(
                                "Fichier supprimé définitivement sur action confirmée : {}",
                                entry.file_name
                            ),
                            None,
                        );
                        IpcResponse::Ok {
                            data: IpcPayload::QuarantineItem(entry),
                        }
                    }
                    Err(e) => IpcResponse::Error {
                        code: "DELETE_REFUSED".to_string(),
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::UpdateConfig {
                mut config,
                new_api_key_plain,
                clear_api_key,
            } => {
                let preserve_key = !clear_api_key && new_api_key_plain.as_ref().is_none_or(|s| s.trim().is_empty());
                if clear_api_key {
                    config.ai.encrypted_api_key_b64 = None;
                } else if let Some(plain) = new_api_key_plain.filter(|s| !s.trim().is_empty()) {
                    match dpapi::protect_api_key_b64(plain.trim(), self.dpapi_scope) {
                        Ok(enc) => config.ai.encrypted_api_key_b64 = Some(enc),
                        Err(e) => {
                            return IpcResponse::Error {
                                code: "DPAPI_ERROR".to_string(),
                                message: e.to_string(),
                            };
                        }
                    }
                }
                if let Err(err) = self.change_config(|current| {
                    if preserve_key {
                        config.ai.encrypted_api_key_b64 = matching_ai_key(current, &config.ai.endpoint_url);
                    }
                    config.ai.has_api_key = config.ai.encrypted_api_key_b64.as_deref().is_some_and(|s| !s.is_empty());
                    config.auto_update_interval_hours = config.effective_auto_update_interval_hours();
                    *current = config;
                }) {
                    return err;
                }
                let sanitized = self.config.read().map(|g| g.sanitized_for_ui()).unwrap_or_default();
                self.sync_protection_flags();
                IpcResponse::Ok {
                    data: IpcPayload::Config(sanitized),
                }
            }
            IpcRequest::AddExclusion { exclusion } => {
                if let Err(err) = self.change_config(|cfg| {
                    let list = &mut cfg.exclusions;
                    if !list.contains(&exclusion) {
                        list.push(exclusion);
                    }
                }) {
                    return err;
                }
                self.sync_protection_flags();
                let sanitized = self
                    .config
                    .read()
                    .map(|g| g.sanitized_for_ui())
                    .unwrap_or_default();
                IpcResponse::Ok {
                    data: IpcPayload::Config(sanitized),
                }
            }
            IpcRequest::RemoveExclusion { exclusion } => {
                if let Err(err) = self.change_config(|cfg| {
                    let list = &mut cfg.exclusions;
                    list.retain(|e| e != &exclusion);
                }) {
                    return err;
                }
                self.sync_protection_flags();
                let sanitized = self
                    .config
                    .read()
                    .map(|g| g.sanitized_for_ui())
                    .unwrap_or_default();
                IpcResponse::Ok {
                    data: IpcPayload::Config(sanitized),
                }
            }
            IpcRequest::SetGameMode { enabled } => {
                if let Err(err) = self.change_config(|cfg| {
                    cfg.game_mode = enabled;
                }) {
                    return err;
                }
                IpcResponse::Ok {
                    data: IpcPayload::Status(self.build_status(caller_is_admin)),
                }
            }
            IpcRequest::UpdateSchedules { schedules } => {
                if let Err(err) = self.change_config(|cfg| {
                    cfg.schedules = schedules;
                }) {
                    return err;
                }
                let sanitized = self
                    .config
                    .read()
                    .map(|g| g.sanitized_for_ui())
                    .unwrap_or_default();
                IpcResponse::Ok {
                    data: IpcPayload::Config(sanitized),
                }
            }
            IpcRequest::UpdateSignaturesNow => {
                let upd_cfg = self
                    .config
                    .read()
                    .map(|g| g.updates.clone())
                    .unwrap_or_default();
                match self.updater.update_from_feeds(
                    &upd_cfg,
                    &self.engine.yara,
                    &self.engine.hash_db,
                ) {
                    Ok(st) => {
                        self.history.append(
                            "signatures",
                            Severity::Low,
                            st.last_update_result
                                .as_deref()
                                .unwrap_or("Vérification des signatures terminée."),
                            None,
                        );
                        IpcResponse::Ok {
                            data: IpcPayload::SignatureDb(st),
                        }
                    }
                    Err(e) => IpcResponse::Error {
                        code: "UPDATE_FAILED".to_string(),
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::RollbackSignatures => {
                match self
                    .updater
                    .rollback(&self.engine.yara, &self.engine.hash_db)
                {
                    Ok(st) => {
                        self.history.append(
                            "signatures",
                            Severity::Medium,
                            "Rollback de la base de signatures effectué.",
                            None,
                        );
                        IpcResponse::Ok {
                            data: IpcPayload::SignatureDb(st),
                        }
                    }
                    Err(e) => IpcResponse::Error {
                        code: "ROLLBACK_FAILED".to_string(),
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::DownloadAppUpdate => {
                let mut info = match self.app_update.read().ok().and_then(|g| g.clone()) {
                    Some(cached) => cached,
                    None => match self.check_app_update_now() {
                        Ok(fresh) => fresh,
                        Err(e) => {
                            return IpcResponse::Error {
                                code: "APP_UPDATE_CHECK_FAILED".to_string(),
                                message: e.to_string(),
                            };
                        }
                    },
                };

                if !info.update_available || info.download_url.is_empty() {
                    return IpcResponse::Error {
                        code: "NO_UPDATE_AVAILABLE".to_string(),
                        message: "Aucune mise à jour disponible à télécharger.".to_string(),
                    };
                }

                let dest_dir = self.data_dir.join("updates");
                match app_updater::download_and_verify_update(&info, &dest_dir) {
                    Ok(local_path) => {
                        let path_str = local_path.to_string_lossy().to_string();
                        info.downloaded_installer_path = Some(path_str.clone());
                        info.last_error = None;
                        if let Ok(mut guard) = self.app_update.write() {
                            *guard = Some(info.clone());
                        }
                        self.history.append(
                            "mise_a_jour",
                            Severity::Low,
                            &format!(
                                "Mise à jour Tanox CyberShield v{} téléchargée et vérifiée (SHA-256).",
                                info.latest_version
                            ),
                            Some(path_str),
                        );
                        IpcResponse::Ok {
                            data: IpcPayload::AppUpdate(info),
                        }
                    }
                    Err(e) => IpcResponse::Error {
                        code: "APP_UPDATE_DOWNLOAD_FAILED".to_string(),
                        message: e.to_string(),
                    },
                }
            }
        }
    }

    /// Resolves the API key safely: NEVER sends the stored DPAPI key to a different
    /// scheme/host/port than the configured `config.ai.endpoint_url` (prevents key exfiltration!).
    fn resolve_ai_key(&self, override_key: Option<String>, target_endpoint_url: &str) -> Option<String> {
        if let Some(k) = override_key.filter(|s| !s.trim().is_empty()) {
            return Some(k);
        }
        let cfg_guard = self.config.read().ok()?;
        let enc = matching_ai_key(&cfg_guard, target_endpoint_url)?;
        dpapi::unprotect_api_key_b64(&enc).ok()
    }

    fn change_config(&self, edit: impl FnOnce(&mut AppConfig)) -> Result<(), IpcResponse> {
        persist_change(&self.config, &self.config_path, edit).map_err(|err| IpcResponse::Error {
            code: "CONFIG_SAVE_FAILED".to_string(),
            message: format!("Impossible d’enregistrer la configuration : {err}"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changing_ai_authority_discards_saved_key() {
        let mut cfg = AppConfig::default();
        cfg.ai.endpoint_url = "https://one.example/v1".into();
        cfg.ai.encrypted_api_key_b64 = Some("placeholder".into());
        assert!(matching_ai_key(&cfg, "https://one.example:443/v2").is_some());
        for url in ["https://two.example/v1", "http://one.example/v1", "https://one.example:444/v1", "invalid"] {
            assert!(matching_ai_key(&cfg, url).is_none());
        }
    }

    #[test]
    fn failed_save_does_not_disable_protection() {
        let cfg = RwLock::new(AppConfig::default());
        let root = std::env::temp_dir().join(Uuid::new_v4().to_string());
        std::fs::create_dir(&root).unwrap();
        let path = root.join("config.json");
        persist_change(&cfg, &path, |c| c.game_mode = true).unwrap();
        std::fs::create_dir(path.with_extension("json.tmp")).unwrap();
        assert!(persist_change(&cfg, &path, |c| c.protection.realtime_enabled = false).is_err());
        assert!(cfg.read().unwrap().protection.realtime_enabled);
        let saved = AppConfig::load_or_default(&path);
        assert!(saved.game_mode && saved.protection.realtime_enabled);
        std::fs::remove_dir(path.with_extension("json.tmp")).unwrap();
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(root).unwrap();
    }
}
