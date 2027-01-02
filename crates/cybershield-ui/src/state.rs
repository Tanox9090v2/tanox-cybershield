use crate::ipc_client::RequestTag;
use cybershield_common::config::{AiConfig, AppConfig, ExclusionRule, ScanSchedule};
use cybershield_common::ipc::IpcRequest;
use cybershield_common::models::{
    AiExplanation, AiPayloadPreview, AiProvider, AiTestResult, AppUpdateInfo, BehaviorAlert,
    BehaviorCategory, DetectedAiServer, HistoryEvent, PauseDuration, ProtectionModule,
    QuarantineEntry, ReportFormat, ScanProgress, ScanType, ServiceStatus, Severity,
    ThreatDetection,
};
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Dashboard,
    Scanner,
    Quarantine,
    Behavior,
    AiPanel,
    History,
    Settings,
}

impl Tab {
    pub const ALL: [Tab; 7] = [
        Tab::Dashboard,
        Tab::Scanner,
        Tab::Quarantine,
        Tab::Behavior,
        Tab::AiPanel,
        Tab::History,
        Tab::Settings,
    ];

    pub fn label_fr(&self) -> &'static str {
        match self {
            Tab::Dashboard => "Tableau de bord",
            Tab::Scanner => "Analyses & Planif.",
            Tab::Quarantine => "Quarantaine",
            Tab::Behavior => "Temps réel & Comport.",
            Tab::AiPanel => "Assistant IA",
            Tab::History => "Historique & Excl.",
            Tab::Settings => "Signatures & Réglages",
        }
    }

    pub fn shortcut_hint(&self) -> &'static str {
        match self {
            Tab::Dashboard => "Ctrl+1",
            Tab::Scanner => "Ctrl+2",
            Tab::Quarantine => "Ctrl+3",
            Tab::Behavior => "Ctrl+4",
            Tab::AiPanel => "Ctrl+5",
            Tab::History => "Ctrl+6",
            Tab::Settings => "Ctrl+7",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastLevel {
    Info,
    Success,
    Warning,
    Error,
}

#[derive(Debug, Clone)]
pub struct Toast {
    pub id: u64,
    pub title: String,
    pub message: String,
    pub level: ToastLevel,
    pub critical: bool,
    pub created_at: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExclusionKind {
    Path,
    Extension,
    Sha256,
}

impl ExclusionKind {
    pub fn label_fr(&self) -> &'static str {
        match self {
            ExclusionKind::Path => "Chemin / Dossier",
            ExclusionKind::Extension => "Extension (.ext)",
            ExclusionKind::Sha256 => "Empreinte SHA-256",
        }
    }
}

#[derive(Debug, Clone)]
pub struct UacConfirmModal {
    pub tag: RequestTag,
    pub title: String,
    pub description: String,
    pub request: IpcRequest,
}

#[derive(Debug, Clone)]
pub struct DeleteQuarantineModal {
    pub entry: QuarantineEntry,
    pub confirmed_checkbox: bool,
}

#[derive(Debug, Clone)]
pub struct RestoreQuarantineModal {
    pub entry: QuarantineEntry,
}

#[derive(Debug, Clone)]
pub struct RemoteAiConsentModal {
    pub threat: ThreatDetection,
    pub preview: AiPayloadPreview,
    pub accepted_checkbox: bool,
}

#[derive(Debug, Clone)]
pub enum ActiveModal {
    UacConfirm(UacConfirmModal),
    DeleteQuarantine(DeleteQuarantineModal),
    RestoreQuarantine(RestoreQuarantineModal),
    RemoteAiConsent(RemoteAiConsentModal),
}

#[derive(Debug, Clone)]
pub enum UiAction {
    RefreshAll,
    StartServiceElevated,
    ToggleModule {
        module: ProtectionModule,
        enabled: bool,
    },
    PauseProtection {
        duration: PauseDuration,
        modules: Vec<ProtectionModule>,
    },
    ResumeProtection,
    SetGameMode(bool),
    StartScan {
        scan_type: ScanType,
        targets: Vec<String>,
    },
    PauseScan,
    ResumeScan,
    StopScan,
    QuarantineThreat(ThreatDetection),
    OpenRestoreQuarantineModal(QuarantineEntry),
    OpenDeleteQuarantineModal(QuarantineEntry),
    SaveSchedules(Vec<ScanSchedule>),
    RefreshBehaviorAlerts,
    RefreshHistory,
    AddExclusion(ExclusionRule),
    RemoveExclusion(ExclusionRule),
    ExportReport {
        format: ReportFormat,
        output_path: String,
    },
    DetectLocalAiServers,
    ListAiModels {
        provider: AiProvider,
        endpoint_url: String,
        api_key_override: Option<String>,
    },
    TestAiConnection {
        provider: AiProvider,
        endpoint_url: String,
        model: String,
        api_key_override: Option<String>,
    },
    SaveAiConfig {
        new_api_key_plain: Option<String>,
        clear_api_key: bool,
    },
    RequestAiExplanation(ThreatDetection),
    UpdateSignaturesNow,
    RollbackSignatures,
    CheckAppUpdate,
    DownloadAppUpdate,
    LaunchDownloadedInstaller(String),
    SaveAutoUpdateConfig {
        auto_signatures: bool,
        auto_app: bool,
        interval_hours: u32,
    },
    SaveClamAvConfig,
    ShowToast {
        title: String,
        message: String,
        level: ToastLevel,
        critical: bool,
    },
}

pub struct AppState {
    pub active_tab: Tab,
    pub service_online: bool,
    pub last_connection_error: Option<String>,
    pub status: Option<ServiceStatus>,
    pub config: AppConfig,

    // Scanner & schedules
    pub scan_progress: ScanProgress,
    pub schedules_draft: Vec<ScanSchedule>,
    pub schedules_dirty: bool,
    pub new_schedule_name: String,
    pub new_schedule_scan_type: ScanType,
    pub new_schedule_freq_kind: u8, // 0=Daily, 1=Weekly, 2=IntervalHours
    pub new_schedule_interval_hours: u32,
    pub new_schedule_hour: u8,
    pub new_schedule_minute: u8,

    // Quarantine
    pub quarantine: Vec<QuarantineEntry>,
    pub quarantine_search: String,

    // Behavior
    pub behavior_alerts: Vec<BehaviorAlert>,
    pub behavior_filter_category: Option<BehaviorCategory>,

    // History & exclusions
    pub history: Vec<HistoryEvent>,
    pub history_search: String,
    pub history_severity_filter: Option<Severity>,
    pub new_exclusion_kind: ExclusionKind,
    pub new_exclusion_value: String,

    // AI panel
    pub ai_draft: AiConfig,
    pub ai_api_key_input: String,
    pub ai_detected_servers: Vec<DetectedAiServer>,
    pub ai_models: Vec<String>,
    pub ai_test_result: Option<AiTestResult>,
    pub ai_selected_threat: Option<ThreatDetection>,
    pub ai_explanation: Option<AiExplanation>,
    pub ai_busy: bool,
    pub ai_config_dirty: bool,

    // Settings / signatures / ClamAV / App auto-updater
    pub signature_busy: bool,
    pub signature_feedback: Option<String>,
    pub app_update_busy: bool,
    pub app_update_info: Option<AppUpdateInfo>,
    pub clamav_binary_draft: String,
    pub clamav_enabled_draft: bool,

    // Modals, toasts & elevated UAC helper tracker
    pub active_modal: Option<ActiveModal>,
    pub toasts: Vec<Toast>,
    pub next_toast_id: u64,

    // Queued actions produced by views
    pub pending_actions: Vec<UiAction>,
}

impl AppState {
    pub fn new() -> Self {
        let default_cfg = AppConfig::default();
        let schedules_draft = default_cfg.schedules.clone();
        Self {
            active_tab: Tab::Dashboard,
            service_online: false,
            last_connection_error: None,
            status: None,
            ai_draft: default_cfg.ai.clone(),
            config: default_cfg,
            scan_progress: ScanProgress::default(),
            schedules_draft,
            schedules_dirty: false,
            new_schedule_name: "Analyse programmée".to_string(),
            new_schedule_scan_type: ScanType::Quick,
            new_schedule_freq_kind: 0,
            new_schedule_interval_hours: 12,
            new_schedule_hour: 12,
            new_schedule_minute: 0,
            quarantine: Vec::new(),
            quarantine_search: String::new(),
            behavior_alerts: Vec::new(),
            behavior_filter_category: None,
            history: Vec::new(),
            history_search: String::new(),
            history_severity_filter: None,
            new_exclusion_kind: ExclusionKind::Path,
            new_exclusion_value: String::new(),
            ai_api_key_input: String::new(),
            ai_detected_servers: Vec::new(),
            ai_models: Vec::new(),
            ai_test_result: None,
            ai_selected_threat: None,
            ai_explanation: None,
            ai_busy: false,
            ai_config_dirty: false,
            signature_busy: false,
            signature_feedback: None,
            app_update_busy: false,
            app_update_info: None,
            clamav_binary_draft: String::new(),
            clamav_enabled_draft: false,
            active_modal: None,
            toasts: Vec::new(),
            next_toast_id: 1,
            pending_actions: Vec::new(),
        }
    }

    pub fn push_action(&mut self, action: UiAction) {
        self.pending_actions.push(action);
    }

    pub fn is_game_mode(&self) -> bool {
        self.status
            .as_ref()
            .map(|s| s.game_mode)
            .unwrap_or(self.config.game_mode)
    }

    pub fn is_ai_enabled(&self) -> bool {
        self.status
            .as_ref()
            .map(|s| s.ai_enabled)
            .unwrap_or(self.config.ai.enabled)
    }

    pub fn add_toast(
        &mut self,
        title: impl Into<String>,
        message: impl Into<String>,
        level: ToastLevel,
        critical: bool,
    ) {
        // Respect Game Mode: silence non-critical notifications while playing.
        if self.is_game_mode() && !critical {
            return;
        }
        let id = self.next_toast_id;
        self.next_toast_id += 1;
        self.toasts.push(Toast {
            id,
            title: title.into(),
            message: message.into(),
            level,
            critical,
            created_at: Instant::now(),
        });
        if self.toasts.len() > 4 {
            self.toasts.remove(0);
        }
    }

    pub fn prune_toasts(&mut self) {
        let now = Instant::now();
        self.toasts.retain(|t| {
            let max_secs = if t.critical {
                10
            } else {
                match t.level {
                    ToastLevel::Error | ToastLevel::Warning => 8,
                    ToastLevel::Info | ToastLevel::Success => 5,
                }
            };
            now.duration_since(t.created_at).as_secs() < max_secs
        });
    }

    pub fn apply_loaded_config(&mut self, cfg: AppConfig) {
        if !self.schedules_dirty {
            self.schedules_draft = cfg.schedules.clone();
        }
        self.clamav_enabled_draft = cfg.clamav.enabled;
        self.clamav_binary_draft = cfg.clamav.binary_path.clone().unwrap_or_default();
        if !self.ai_config_dirty {
            self.ai_draft = cfg.ai.clone();
        }
        // These fields are controlled by the service, independently of text edits.
        self.ai_draft.enabled = cfg.ai.enabled;
        self.ai_draft.has_api_key = cfg.ai.has_api_key;
        self.config = cfg;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsaved_ai_edits_are_separate_from_persisted_settings() {
        let mut state = AppState::new();
        state.ai_draft.model = "draft".into();
        state.ai_config_dirty = true;
        let mut cfg = AppConfig::default();
        cfg.ai.model = "active".into();
        cfg.ai.enabled = true;
        state.apply_loaded_config(cfg);
        assert_eq!(state.config.ai.model, "active");
        assert_eq!(state.ai_draft.model, "draft");
        assert!(state.ai_draft.enabled);
    }
}
