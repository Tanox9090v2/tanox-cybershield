use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label_fr(&self) -> &'static str {
        match self {
            Severity::Low => "Faible",
            Severity::Medium => "Moyenne",
            Severity::High => "Élevée",
            Severity::Critical => "Critique",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionModule {
    Realtime,
    Behavior,
    WebLocal,
    Ai,
}

impl ProtectionModule {
    pub fn label_fr(&self) -> &'static str {
        match self {
            ProtectionModule::Realtime => "Protection en temps réel",
            ProtectionModule::Behavior => "Détection comportementale",
            ProtectionModule::WebLocal => "Bouclier réseau / web local",
            ProtectionModule::Ai => "Assistant IA (facultatif)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PauseDuration {
    Minutes15,
    Hour1,
    UntilReboot,
}

impl PauseDuration {
    pub fn label_fr(&self) -> &'static str {
        match self {
            PauseDuration::Minutes15 => "15 minutes",
            PauseDuration::Hour1 => "1 heure",
            PauseDuration::UntilReboot => "Jusqu'au redémarrage",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanType {
    Quick,
    Full,
    Custom,
    Usb,
    SingleFile,
}

impl ScanType {
    pub fn label_fr(&self) -> &'static str {
        match self {
            ScanType::Quick => "Analyse rapide",
            ScanType::Full => "Analyse complète",
            ScanType::Custom => "Analyse personnalisée",
            ScanType::Usb => "Analyse clé USB",
            ScanType::SingleFile => "Analyse fichier ciblé",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    Idle,
    Running,
    Paused,
    Completed,
    Cancelled,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatDetection {
    pub id: String,
    pub detected_at: DateTime<Utc>,
    pub file_path: String,
    pub threat_name: String,
    pub engine: String,
    pub severity: Severity,
    pub reason: String,
    pub sha256: String,
    pub file_size: u64,
    pub matched_rules: Vec<String>,
    pub technical_indicators: Vec<String>,
    pub quarantined: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanProgress {
    pub job_id: Option<String>,
    pub scan_type: Option<ScanType>,
    pub status: ScanStatus,
    pub files_scanned: u64,
    pub files_skipped: u64,
    pub bytes_scanned: u64,
    pub total_estimated: u64,
    pub current_file: String,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
    pub threats: Vec<ThreatDetection>,
    pub error_message: Option<String>,
}

impl Default for ScanProgress {
    fn default() -> Self {
        Self {
            job_id: None,
            scan_type: None,
            status: ScanStatus::Idle,
            files_scanned: 0,
            files_skipped: 0,
            bytes_scanned: 0,
            total_estimated: 0,
            current_file: String::new(),
            started_at: None,
            finished_at: None,
            threats: Vec::new(),
            error_message: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,
    pub original_path: String,
    pub file_name: String,
    pub threat_name: String,
    pub severity: Severity,
    pub reason: String,
    pub sha256: String,
    pub original_size: u64,
    pub quarantined_at: DateTime<Utc>,
    pub vault_file: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BehaviorCategory {
    RansomwareMassModify,
    StartupPersistence,
    HiddenPowerShell,
    ScheduledTaskCreated,
    NewProcessSuspicious,
    UsbDeviceConnected,
}

impl BehaviorCategory {
    pub fn label_fr(&self) -> &'static str {
        match self {
            BehaviorCategory::RansomwareMassModify => "Modification massive de fichiers (rançongiciel)",
            BehaviorCategory::StartupPersistence => "Ajout au démarrage Windows",
            BehaviorCategory::HiddenPowerShell => "PowerShell caché / obfusqué",
            BehaviorCategory::ScheduledTaskCreated => "Nouvelle tâche planifiée",
            BehaviorCategory::NewProcessSuspicious => "Nouveau programme suspect",
            BehaviorCategory::UsbDeviceConnected => "Clé USB détectée",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehaviorAlert {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub category: BehaviorCategory,
    pub severity: Severity,
    pub title: String,
    pub description: String,
    pub process_name: Option<String>,
    pub pid: Option<u32>,
    pub target_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryEvent {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub category: String,
    pub severity: Severity,
    pub message: String,
    pub details: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureDbStatus {
    pub version: String,
    pub updated_at: String,
    pub yara_rules_count: usize,
    pub hash_signatures_count: usize,
    pub last_update_result: Option<String>,
    pub can_rollback: bool,
    pub active_slot: String,
}

impl Default for SignatureDbStatus {
    fn default() -> Self {
        Self {
            version: "bundled-3.0.0".to_string(),
            updated_at: "Hors ligne (base intégrée)".to_string(),
            yara_rules_count: 0,
            hash_signatures_count: 0,
            last_update_result: None,
            can_rollback: false,
            active_slot: "primary".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppUpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: String,
    pub download_url: String,
    pub asset_name: String,
    pub expected_sha256: Option<String>,
    pub published_at: Option<String>,
    pub checked_at: DateTime<Utc>,
    pub last_error: Option<String>,
    pub downloaded_installer_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceStatus {
    pub app_version: String,
    pub running_as_service: bool,
    pub caller_is_admin: bool,
    pub realtime_active: bool,
    pub behavior_active: bool,
    pub web_local_active: bool,
    pub ai_enabled: bool,
    pub game_mode: bool,
    pub paused_modules: Vec<ProtectionModule>,
    pub pause_until: Option<DateTime<Utc>>,
    pub pause_until_reboot: bool,
    pub quarantine_count: usize,
    pub behavior_alert_count: usize,
    pub signature_db: SignatureDbStatus,
    pub scan_status: ScanStatus,
    pub cpu_percent: f32,
    pub memory_mb: f32,
    pub watched_paths: Vec<String>,
    pub clamav_available: bool,
    pub limitations_notice: String,
    #[serde(default)]
    pub app_update: Option<AppUpdateInfo>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportFormat {
    Json,
    Html,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiProvider {
    Ollama,
    LmStudio,
    OpenAiCompatible,
}

impl AiProvider {
    pub fn default_url(&self) -> &'static str {
        match self {
            AiProvider::Ollama => "http://127.0.0.1:11434",
            AiProvider::LmStudio => "http://127.0.0.1:1234/v1",
            AiProvider::OpenAiCompatible => "http://127.0.0.1:18080/v1",
        }
    }

    pub fn label_fr(&self) -> &'static str {
        match self {
            AiProvider::Ollama => "Ollama (local)",
            AiProvider::LmStudio => "LM Studio (local)",
            AiProvider::OpenAiCompatible => "API compatible OpenAI",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectedAiServer {
    pub provider: AiProvider,
    pub name: String,
    pub endpoint_url: String,
    pub models: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiPayloadPreview {
    pub endpoint_url: String,
    pub is_remote: bool,
    pub model: String,
    pub payload_json: String,
    pub privacy_notice: String,
}

/// Strictly validated JSON structure returned by the optional AI advisor.
/// Note: The AI can ONLY advise and explain; it can NEVER mark a threat safe
/// against the engine verdict, delete files, execute commands, or alter settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiExplanation {
    pub summary_fr: String,
    pub risk_level: String,
    pub recommended_action_fr: String,
    pub technical_notes_fr: String,
    pub engine_verdict_preserved: bool,
    pub provider_used: String,
    pub model_used: String,
    pub latency_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiTestResult {
    pub ok: bool,
    pub message: String,
    pub latency_ms: u64,
    pub models_found: Vec<String>,
}
