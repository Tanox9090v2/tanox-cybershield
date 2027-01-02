use crate::config::{AppConfig, ExclusionRule, ScanSchedule};
use crate::models::{
    AiExplanation, AiPayloadPreview, AiProvider, AiTestResult, AppUpdateInfo, BehaviorAlert,
    DetectedAiServer, HistoryEvent, PauseDuration, ProtectionModule, QuarantineEntry,
    ReportFormat, ScanProgress, ScanType, ServiceStatus, Severity, SignatureDbStatus,
    ThreatDetection,
};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};

pub const MAX_IPC_MESSAGE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", content = "args", rename_all = "snake_case")]
pub enum IpcRequest {
    // Non-privileged read & scan commands
    Ping,
    GetStatus,
    GetConfig,
    StartScan {
        scan_type: ScanType,
        targets: Vec<String>,
    },
    PauseScan,
    ResumeScan,
    StopScan,
    GetScanProgress,
    ScanSingleFile {
        file_path: String,
    },
    ListQuarantine,
    QuarantineFile {
        file_path: String,
        threat_name: String,
        severity: Severity,
        reason: String,
    },
    ListBehaviorAlerts {
        limit: usize,
    },
    ListHistory {
        limit: usize,
    },
    ExportReport {
        format: ReportFormat,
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
    BuildAiPayloadPreview {
        threat: ThreatDetection,
    },
    ExplainThreatWithAi {
        threat: ThreatDetection,
        user_confirmed_remote: bool,
    },
    CheckAppUpdate,

    // Privileged commands (require Elevated Administrator token on Windows Service)
    SetModuleEnabled {
        module: ProtectionModule,
        enabled: bool,
    },
    PauseProtection {
        duration: PauseDuration,
        modules: Vec<ProtectionModule>,
    },
    ResumeProtection,
    RestoreQuarantine {
        id: String,
    },
    DeleteQuarantineConfirmed {
        id: String,
        confirm_token: String,
    },
    UpdateConfig {
        config: AppConfig,
        new_api_key_plain: Option<String>,
        clear_api_key: bool,
    },
    AddExclusion {
        exclusion: ExclusionRule,
    },
    RemoveExclusion {
        exclusion: ExclusionRule,
    },
    SetGameMode {
        enabled: bool,
    },
    UpdateSchedules {
        schedules: Vec<ScanSchedule>,
    },
    UpdateSignaturesNow,
    RollbackSignatures,
    DownloadAppUpdate,
}

impl IpcRequest {
    /// Returns true if this command alters security posture, quarantine, exclusions,
    /// or persistent configuration and MUST require Administrator elevation.
    pub fn requires_admin(&self) -> bool {
        match self {
            IpcRequest::SetModuleEnabled { module, enabled } => {
                // Disabling any protection shield requires Admin; enabling AI or protection
                // when changing config also requires Admin unless merely enabling a core shield.
                matches!(
                    module,
                    ProtectionModule::Realtime
                        | ProtectionModule::Behavior
                        | ProtectionModule::WebLocal
                ) && !enabled
                    || matches!(module, ProtectionModule::Ai)
            }
            IpcRequest::QuarantineFile { .. }
            | IpcRequest::ListAiModels { .. }
            | IpcRequest::TestAiConnection { .. }
            | IpcRequest::PauseProtection { .. }
            | IpcRequest::RestoreQuarantine { .. }
            | IpcRequest::DeleteQuarantineConfirmed { .. }
            | IpcRequest::UpdateConfig { .. }
            | IpcRequest::AddExclusion { .. }
            | IpcRequest::RemoveExclusion { .. }
            | IpcRequest::SetGameMode { .. }
            | IpcRequest::UpdateSchedules { .. }
            | IpcRequest::UpdateSignaturesNow
            | IpcRequest::RollbackSignatures
            | IpcRequest::DownloadAppUpdate => true,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    Ok { data: IpcPayload },
    Error { code: String, message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum IpcPayload {
    Pong { version: String },
    Ack { message: String },
    ReportContent { format: ReportFormat, content: String },
    Status(ServiceStatus),
    Config(AppConfig),
    ScanProgress(ScanProgress),
    SingleScanResult(Option<ThreatDetection>),
    QuarantineList(Vec<QuarantineEntry>),
    QuarantineItem(QuarantineEntry),
    BehaviorAlerts(Vec<BehaviorAlert>),
    History(Vec<HistoryEvent>),
    SignatureDb(SignatureDbStatus),
    DetectedAiServers(Vec<DetectedAiServer>),
    AiModels(Vec<String>),
    AiTest(AiTestResult),
    AiPreview(AiPayloadPreview),
    AiExplanation(AiExplanation),
    AppUpdate(AppUpdateInfo),
}

pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, value: &T) -> std::io::Result<()> {
    let payload = serde_json::to_vec(value)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    if payload.len() > MAX_IPC_MESSAGE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "IPC payload exceeds maximum size",
        ));
    }
    let len = (payload.len() as u32).to_le_bytes();
    writer.write_all(&len)?;
    writer.write_all(&payload)?;
    writer.flush()
}

pub fn read_frame<R: Read, T: for<'de> Deserialize<'de>>(reader: &mut R) -> std::io::Result<T> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_IPC_MESSAGE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("Invalid IPC frame size: {}", len),
        ));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    serde_json::from_slice(&buf)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    #[test]
    fn app_update_ipc_admin_policy_and_roundtrip() {
        assert!(!IpcRequest::CheckAppUpdate.requires_admin());
        assert!(IpcRequest::DownloadAppUpdate.requires_admin());

        let info = AppUpdateInfo {
            current_version: "3.0.2".into(),
            latest_version: "3.0.3".into(),
            update_available: true,
            release_url: "https://github.com/Tanox9090v2/tanox-cybershield/releases/tag/v3.0.3"
                .into(),
            download_url: "https://github.com/Tanox9090v2/tanox-cybershield/releases/download/v3.0.3/TanoxCyberShield-Setup-Windows-x64.exe"
                .into(),
            asset_name: "TanoxCyberShield-Setup-Windows-x64.exe".into(),
            expected_sha256: Some(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            ),
            published_at: Some("2026-06-01T12:00:00Z".into()),
            checked_at: Utc::now(),
            last_error: None,
            downloaded_installer_path: Some(
                r"C:\Temp\TanoxCyberShield-Setup-Windows-x64.exe".into(),
            ),
        };

        let resp = IpcResponse::Ok {
            data: IpcPayload::AppUpdate(info.clone()),
        };
        let mut buf = Vec::new();
        write_frame(&mut buf, &resp).unwrap();
        let decoded: IpcResponse = read_frame(&mut buf.as_slice()).unwrap();
        match decoded {
            IpcResponse::Ok {
                data: IpcPayload::AppUpdate(out),
            } => {
                assert_eq!(out.latest_version, "3.0.3");
                assert!(out.update_available);
                assert_eq!(out.downloaded_installer_path, info.downloaded_installer_path);
            }
            other => panic!("unexpected response: {:?}", other),
        }
    }
}
