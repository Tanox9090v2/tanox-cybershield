use crate::models::{AiProvider, ProtectionModule, ScanType};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectionConfig {
    pub realtime_enabled: bool,
    pub behavior_enabled: bool,
    pub web_local_enabled: bool,
    pub pause_until: Option<DateTime<Utc>>,
    pub pause_until_reboot: bool,
    pub paused_modules: Vec<ProtectionModule>,
}

impl Default for ProtectionConfig {
    fn default() -> Self {
        Self {
            realtime_enabled: true,
            behavior_enabled: true,
            web_local_enabled: true,
            pause_until: None,
            pause_until_reboot: false,
            paused_modules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum ExclusionRule {
    Path(String),
    Extension(String),
    Sha256(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleFrequency {
    Daily,
    Weekly,
    IntervalHours(u32),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSchedule {
    pub id: String,
    pub name: String,
    pub scan_type: ScanType,
    pub custom_targets: Vec<String>,
    pub frequency: ScheduleFrequency,
    pub hour: u8,
    pub minute: u8,
    pub enabled: bool,
    pub last_run: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiConfig {
    /// Disabled by default! Everything works identically with AI disabled.
    pub enabled: bool,
    pub provider: AiProvider,
    pub endpoint_url: String,
    pub model: String,
    /// DPAPI-encrypted API key (Base64). Never stored in plaintext.
    #[serde(default)]
    pub encrypted_api_key_b64: Option<String>,
    /// Derived status field sent to UI; never leaks the actual key.
    #[serde(default)]
    pub has_api_key: bool,
    pub timeout_secs: u64,
    pub allow_remote_api: bool,
    /// By default only technical metadata (hash, matched rules, PE imports) is sent,
    /// never the whole file, and Windows usernames are masked in paths.
    pub technical_metadata_only: bool,
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: AiProvider::Ollama,
            endpoint_url: AiProvider::Ollama.default_url().to_string(),
            model: String::new(),
            encrypted_api_key_b64: None,
            has_api_key: false,
            timeout_secs: 15,
            allow_remote_api: false,
            technical_metadata_only: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureFeedSource {
    pub name: String,
    pub url: String,
    pub kind: String, // "sha256_list" | "yara_bundle"
    pub license: String,
    pub enabled: bool,
    pub expected_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateConfig {
    pub auto_update_signatures: bool,
    pub sources: Vec<SignatureFeedSource>,
}

impl Default for UpdateConfig {
    fn default() -> Self {
        Self {
            auto_update_signatures: true,
            sources: vec![SignatureFeedSource {
                name: "Abuse.ch MalwareBazaar (Recent SHA-256)".to_string(),
                url: "https://bazaar.abuse.ch/export/txt/sha256/recent/".to_string(),
                kind: "sha256_list".to_string(),
                license: "CC0-1.0".to_string(),
                enabled: true,
                expected_sha256: None,
            }],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ClamAvConfig {
    pub enabled: bool,
    pub binary_path: Option<String>,
}

fn default_true() -> bool {
    true
}

fn default_auto_update_interval_hours() -> u32 {
    6
}

fn deserialize_clamped_update_interval<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val = u32::deserialize(deserializer)?;
    Ok(val.clamp(1, 168))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub protection: ProtectionConfig,
    pub exclusions: Vec<ExclusionRule>,
    pub schedules: Vec<ScanSchedule>,
    pub game_mode: bool,
    pub ai: AiConfig,
    pub updates: UpdateConfig,
    pub clamav: ClamAvConfig,
    #[serde(default = "default_true")]
    pub auto_update_signatures: bool,
    #[serde(default = "default_true")]
    pub auto_check_app_updates: bool,
    #[serde(
        default = "default_auto_update_interval_hours",
        deserialize_with = "deserialize_clamped_update_interval"
    )]
    pub auto_update_interval_hours: u32,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            protection: ProtectionConfig::default(),
            exclusions: Vec::new(),
            schedules: vec![ScanSchedule {
                id: "default-daily-quick".to_string(),
                name: "Analyse rapide quotidienne".to_string(),
                scan_type: ScanType::Quick,
                custom_targets: Vec::new(),
                frequency: ScheduleFrequency::Daily,
                hour: 12,
                minute: 0,
                enabled: false,
                last_run: None,
            }],
            game_mode: false,
            ai: AiConfig::default(),
            updates: UpdateConfig::default(),
            clamav: ClamAvConfig::default(),
            auto_update_signatures: true,
            auto_check_app_updates: true,
            auto_update_interval_hours: 6,
        }
    }
}

impl AppConfig {
    /// Returns `auto_update_interval_hours` guaranteed to be within 1..=168 hours.
    pub fn effective_auto_update_interval_hours(&self) -> u32 {
        self.auto_update_interval_hours.clamp(1, 168)
    }

    /// Returns a copy safe to send over IPC to the UI (strips encrypted key blob, sets has_api_key).
    pub fn sanitized_for_ui(&self) -> Self {
        let mut copy = self.clone();
        copy.ai.has_api_key = self
            .ai
            .encrypted_api_key_b64
            .as_deref()
            .map(|s| !s.is_empty())
            .unwrap_or(false);
        copy.ai.encrypted_api_key_b64 = None;
        copy
    }

    pub fn load_or_default(path: &Path) -> Self {
        if let Ok(raw) = std::fs::read_to_string(path) {
            if let Ok(mut cfg) = serde_json::from_str::<AppConfig>(&raw) {
                cfg.ai.has_api_key = cfg
                    .ai
                    .encrypted_api_key_b64
                    .as_deref()
                    .map(|s| !s.is_empty())
                    .unwrap_or(false);
                return cfg;
            }
        }
        Self::default()
    }

    pub fn save_atomic(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        std::fs::write(&tmp, json)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }
}

pub fn default_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(pd) = std::env::var("ProgramData") {
            return PathBuf::from(pd).join("TanoxCyberShield");
        }
        return PathBuf::from(r"C:\ProgramData\TanoxCyberShield");
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("TanoxCyberShield");
        }
        return PathBuf::from("/Library/Application Support/TanoxCyberShield");
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
            if !xdg.trim().is_empty() {
                return PathBuf::from(xdg).join("tanox-cybershield");
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("tanox-cybershield");
        }
        PathBuf::from("/var/lib/tanox-cybershield")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_config_without_auto_update_fields_deserializes_with_defaults() {
        let mut val = serde_json::to_value(AppConfig::default()).unwrap();
        let obj = val.as_object_mut().unwrap();
        obj.remove("auto_update_signatures");
        obj.remove("auto_check_app_updates");
        obj.remove("auto_update_interval_hours");

        let parsed: AppConfig = serde_json::from_value(val).unwrap();
        assert!(parsed.auto_update_signatures);
        assert!(parsed.auto_check_app_updates);
        assert_eq!(parsed.auto_update_interval_hours, 6);
    }

    #[test]
    fn auto_update_interval_hours_clamps_to_valid_range() {
        let mut val = serde_json::to_value(AppConfig::default()).unwrap();
        val["auto_update_interval_hours"] = serde_json::json!(0);
        let low: AppConfig = serde_json::from_value(val.clone()).unwrap();
        assert_eq!(low.auto_update_interval_hours, 1);

        val["auto_update_interval_hours"] = serde_json::json!(999);
        let high: AppConfig = serde_json::from_value(val).unwrap();
        assert_eq!(high.auto_update_interval_hours, 168);
    }
}
