use crate::ipc_client::{
    self, is_admin_required_error, IpcClientError, IpcWorker, RequestTag,
};
use crate::state::{
    ActiveModal, AppState, DeleteQuarantineModal, RemoteAiConsentModal, RestoreQuarantineModal,
    Tab, ToastLevel, UacConfirmModal, UiAction,
};
use crate::theme::{
    self, ACCENT_CYAN, BG_CARD, BG_CARD_ALT, BG_DARK, BG_INPUT, BG_SIDEBAR, BORDER_SUBTLE,
    DANGER_RED, DANGER_SOFT, NavIcon, PRIMARY_SKY, ShieldState, SUCCESS_GREEN, TEXT_MUTED,
    TEXT_PRIMARY, TEXT_SECONDARY, WARNING_AMBER, WARNING_SOFT,
};
use crate::tray::{self, SystemTray, TrayAction};
use crate::views;
use cybershield_common::ipc::{IpcPayload, IpcRequest, IpcResponse};
use cybershield_common::models::{ScanStatus, ScanType};
use cybershield_common::sanitize::is_loopback_endpoint;
use egui::{
    Align2, Color32, CornerRadius, Frame, Key, Margin, RichText, ScrollArea, Stroke, TextureHandle,
    Vec2, ViewportCommand,
};
use std::time::{Duration, Instant};

struct PendingElevation {
    reply: std::sync::mpsc::Receiver<Result<IpcResponse, String>>,
    started: Instant,
    action: UacConfirmModal,
}

pub struct CyberShieldApp {
    pending_elevated_result: Option<PendingElevation>,
    state: AppState,
    ipc: IpcWorker,
    tray: Option<SystemTray>,
    #[allow(dead_code)]
    logo_texture: Option<TextureHandle>,
    last_status_poll: Instant,
    last_scan_poll: Instant,
    allow_quit: bool,
    startup_scan_path: Option<String>,
    did_initial_load: bool,
}

impl CyberShieldApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        pipe_name: String,
        startup_scan_path: Option<String>,
    ) -> Self {
        theme::apply_theme(&cc.egui_ctx);

        let ipc = IpcWorker::spawn(pipe_name);
        ipc.bind_context(&cc.egui_ctx);

        let tray = SystemTray::try_create();
        if tray.is_none() {
            cc.egui_ctx.send_viewport_cmd(ViewportCommand::Visible(true));
        }
        let logo_texture = load_logo_texture(&cc.egui_ctx);

        let mut state = AppState::new();
        if startup_scan_path.is_some() {
            state.active_tab = Tab::Scanner;
        }

        let now = Instant::now();
        Self {
            state,
            pending_elevated_result: None,
            ipc,
            tray,
            logo_texture,
            last_status_poll: now - Duration::from_secs(10),
            last_scan_poll: now - Duration::from_secs(10),
            allow_quit: false,
            startup_scan_path,
            did_initial_load: false,
        }
    }

    fn trigger_initial_load(&mut self) {
        self.did_initial_load = true;
        self.ipc.send(RequestTag::PollStatus, IpcRequest::GetStatus);
        self.ipc.send(RequestTag::LoadConfig, IpcRequest::GetConfig);
        self.ipc
            .send(RequestTag::PollScanProgress, IpcRequest::GetScanProgress);
        self.ipc
            .send(RequestTag::LoadQuarantine, IpcRequest::ListQuarantine);
        self.ipc.send(
            RequestTag::LoadBehaviorAlerts,
            IpcRequest::ListBehaviorAlerts { limit: 150 },
        );
        self.ipc
            .send(RequestTag::LoadHistory, IpcRequest::ListHistory { limit: 200 });

        if let Some(path) = self.startup_scan_path.take() {
            let scan_type = if std::path::Path::new(&path).is_file() {
                ScanType::SingleFile
            } else {
                ScanType::Custom
            };
            self.ipc.send(
                RequestTag::UserAction {
                    label: format!("Analyse ciblée ({})", path),
                },
                IpcRequest::StartScan {
                    scan_type,
                    targets: vec![path],
                },
            );
        }
    }

    fn handle_keyboard_shortcuts(&mut self, ctx: &egui::Context) {
        if ctx.wants_keyboard_input() {
            // Still allow Escape to close modals
            if ctx.input(|i| i.key_pressed(Key::Escape)) && self.state.active_modal.is_some() {
                self.state.active_modal = None;
            }
            return;
        }

        ctx.input(|i| {
            if i.key_pressed(Key::Escape) && self.state.active_modal.is_some() {
                self.state.active_modal = None;
            }
            if i.modifiers.ctrl {
                let shortcuts = [
                    (Key::Num1, Tab::Dashboard),
                    (Key::Num2, Tab::Scanner),
                    (Key::Num3, Tab::Quarantine),
                    (Key::Num4, Tab::Behavior),
                    (Key::Num5, Tab::AiPanel),
                    (Key::Num6, Tab::History),
                    (Key::Num7, Tab::Settings),
                ];
                for (key, tab) in shortcuts {
                    if i.key_pressed(key) {
                        self.state.active_tab = tab;
                    }
                }
            }
        });
    }

    fn poll_tray_and_close(&mut self, ctx: &egui::Context) {
        if let Some(tray) = &self.tray {
            if let Some(action) = tray.poll_action() {
                match action {
                    TrayAction::OpenWindow => {
                        ctx.send_viewport_cmd(ViewportCommand::Visible(true));
                        ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
                        ctx.send_viewport_cmd(ViewportCommand::Focus);
                    }
                    TrayAction::QuickScan => {
                        ctx.send_viewport_cmd(ViewportCommand::Visible(true));
                        ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
                        ctx.send_viewport_cmd(ViewportCommand::Focus);
                        self.state.active_tab = Tab::Scanner;
                        self.state.push_action(UiAction::StartScan {
                            scan_type: ScanType::Quick,
                            targets: Vec::new(),
                        });
                    }
                    TrayAction::QuitUi => {
                        self.allow_quit = true;
                        ctx.send_viewport_cmd(ViewportCommand::Close);
                    }
                }
            }
        }

        // Minimize to system tray instead of closing when tray icon is active
        if ctx.input(|i| i.viewport().close_requested()) && !self.allow_quit && self.tray.is_some() {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
        }
    }

    fn poll_timers(&mut self) {
        let now = Instant::now();

        if now.duration_since(self.last_status_poll) >= Duration::from_millis(2500) {
            self.last_status_poll = now;
            self.ipc.send(RequestTag::PollStatus, IpcRequest::GetStatus);
        }

        let scan_interval = if matches!(
            self.state.scan_progress.status,
            ScanStatus::Running | ScanStatus::Paused
        ) {
            Duration::from_millis(500)
        } else {
            Duration::from_secs(4)
        };
        if now.duration_since(self.last_scan_poll) >= scan_interval {
            self.last_scan_poll = now;
            if self.state.service_online {
                self.ipc
                    .send(RequestTag::PollScanProgress, IpcRequest::GetScanProgress);
            }
        }

        if let Some(pending) = self.pending_elevated_result.take() {
            use std::sync::mpsc::TryRecvError;
            let result = match pending.reply.try_recv() {
                Ok(Ok(IpcResponse::Ok { mut data })) => {
                    // The helper is elevated. The original interface remains a standard client.
                    if let IpcPayload::Status(status) = &mut data {
                        status.caller_is_admin = false;
                    }
                    self.complete_action(pending.action.tag, &pending.action.request, data);
                    self.refresh_all_data();
                    return;
                }
                Ok(Ok(IpcResponse::Error { code, message })) => format!("{code} · {message}"),
                Ok(Err(message)) => message,
                Err(TryRecvError::Disconnected) => "Assistant administrateur interrompu.".into(),
                Err(TryRecvError::Empty) if pending.started.elapsed() < Duration::from_secs(180) => {
                    self.pending_elevated_result = Some(pending);
                    return;
                }
                Err(TryRecvError::Empty) => "Délai dépassé. Vérifiez le résultat avant de réessayer.".into(),
            };
            self.state.signature_busy = false;
            self.state.ai_busy = false;
            self.state.app_update_busy = false;
            self.state.add_toast("Action administrateur", result, ToastLevel::Error, true);
        }
    }

    fn complete_action(&mut self, tag: RequestTag, request: &IpcRequest, data: IpcPayload) {
        match request {
            IpcRequest::UpdateSchedules { .. } => self.state.schedules_dirty = false,
            IpcRequest::UpdateConfig { clear_api_key, .. } if matches!(tag, RequestTag::SaveAi) => {
                if !clear_api_key {
                    self.state.ai_config_dirty = false;
                }
                self.state.ai_api_key_input.clear();
            }
            _ => {}
        }
        if matches!(data, IpcPayload::Config(_) | IpcPayload::Status(_)) && request.requires_admin() {
            self.state.add_toast("Protection", "Modification enregistrée.", ToastLevel::Success, false);
        }
        if let IpcPayload::QuarantineItem(item) = &data {
            let (title, message) = match request {
                IpcRequest::RestoreQuarantine { .. } => (
                    "Fichier restauré",
                    format!("Restauration à l’emplacement d’origine · {}", item.original_path),
                ),
                IpcRequest::DeleteQuarantineConfirmed { .. } => (
                    "Suppression confirmée",
                    format!("{} a été supprimé de la quarantaine.", item.file_name),
                ),
                _ => (
                    "Fichier isolé en quarantaine",
                    format!("{} a été chiffré et déplacé en quarantaine.", item.file_name),
                ),
            };
            self.state.add_toast(title, message, ToastLevel::Success, false);
        }
        self.handle_ipc_payload(tag, data);
    }

    fn refresh_all_data(&self) {
        self.ipc.send(RequestTag::PollStatus, IpcRequest::GetStatus);
        self.ipc.send(RequestTag::LoadConfig, IpcRequest::GetConfig);
        self.ipc
            .send(RequestTag::PollScanProgress, IpcRequest::GetScanProgress);
        self.ipc
            .send(RequestTag::LoadQuarantine, IpcRequest::ListQuarantine);
        self.ipc.send(
            RequestTag::LoadBehaviorAlerts,
            IpcRequest::ListBehaviorAlerts { limit: 150 },
        );
        self.ipc
            .send(RequestTag::LoadHistory, IpcRequest::ListHistory { limit: 200 });
    }

    fn process_ipc_events(&mut self) {
        let events = self.ipc.drain_events();
        for ev in events {
            match ev.result {
                Err(err) => {
                    if matches!(err, IpcClientError::ServiceOffline(_)) || matches!(ev.tag, RequestTag::PollStatus) {
                        self.state.service_online = false;
                        self.state.last_connection_error = Some(err.to_string());
                    }
                    match ev.tag {
                        RequestTag::PollStatus | RequestTag::PollScanProgress => {}
                        RequestTag::DetectAiServers
                        | RequestTag::ListAiModels
                        | RequestTag::TestAiConnection
                        | RequestTag::BuildAiPreview { .. }
                        | RequestTag::ExplainWithAi => {
                            self.state.ai_busy = false;
                            self.state.add_toast(
                                "Assistant IA",
                                err.to_string(),
                                ToastLevel::Error,
                                false,
                            );
                        }
                        RequestTag::UpdateSignatures | RequestTag::RollbackSignatures => {
                            self.state.signature_busy = false;
                            self.state.add_toast(
                                "Base de signatures",
                                err.to_string(),
                                ToastLevel::Error,
                                false,
                            );
                        }
                        RequestTag::CheckAppUpdate | RequestTag::DownloadAppUpdate => {
                            self.state.app_update_busy = false;
                            self.state.add_toast(
                                "Mise à jour logicielle",
                                err.to_string(),
                                ToastLevel::Error,
                                false,
                            );
                        }
                        _ => {
                            self.state.add_toast(
                                "Communication service",
                                err.to_string(),
                                ToastLevel::Error,
                                false,
                            );
                        }
                    }
                }
                Ok(resp) => {
                    if matches!(ev.tag, RequestTag::PollStatus) {
                        if let IpcResponse::Error { message, .. } = &resp {
                            self.state.service_online = false;
                            self.state.last_connection_error = Some(message.clone());
                            continue;
                        }
                    }
                    let was_offline = !self.state.service_online && matches!(resp, IpcResponse::Ok { data: IpcPayload::Status(_) });
                    if was_offline {
                        self.state.service_online = true;
                        self.state.last_connection_error = None;
                        self.ipc.send(RequestTag::LoadConfig, IpcRequest::GetConfig);
                        self.ipc
                            .send(RequestTag::LoadQuarantine, IpcRequest::ListQuarantine);
                        self.ipc.send(
                            RequestTag::LoadBehaviorAlerts,
                            IpcRequest::ListBehaviorAlerts { limit: 150 },
                        );
                        self.ipc
                            .send(RequestTag::LoadHistory, IpcRequest::ListHistory { limit: 200 });
                    }

                    // Intercept ADMIN_REQUIRED and show clear UAC elevation modal!
                    if is_admin_required_error(&resp) {
                        self.state.signature_busy = false;
                        self.state.ai_busy = false;
                        self.state.app_update_busy = false;
                        if self.pending_elevated_result.is_some() || self.state.active_modal.is_some() {
                            self.state.add_toast("Action en attente", "Terminez la confirmation en cours puis réessayez.", ToastLevel::Warning, true);
                            continue;
                        }
                        let desc = match &resp {
                            IpcResponse::Error { message, .. } => message.clone(),
                            _ => "Cette action protégée requiert des droits administrateur.".to_string(),
                        };
                        let title = match &ev.tag {
                            RequestTag::UserAction { label } => {
                                format!("Confirmation administrateur — {}", label)
                            }
                            RequestTag::UpdateSignatures => {
                                "Confirmation administrateur — Mise à jour des signatures".to_string()
                            }
                            RequestTag::RollbackSignatures => {
                                "Confirmation administrateur — Rollback de la base".to_string()
                            }
                            RequestTag::SaveAi => "Enregistrer les réglages IA".into(),
                            RequestTag::TestAiConnection => "Tester la connexion IA".into(),
                            RequestTag::ListAiModels => "Charger la liste des modèles IA".into(),
                            RequestTag::DownloadAppUpdate => {
                                "Télécharger et vérifier la mise à jour (SHA-256)".into()
                            }
                            _ => "Confirmation administrateur requise (UAC)".to_string(),
                        };
                        self.state.active_modal = Some(ActiveModal::UacConfirm(UacConfirmModal {
                            title,
                            description: desc,
                            tag: ev.tag,
                            request: ev.request,
                        }));
                        continue;
                    }

                    match resp {
                        IpcResponse::Error { code, message } => {
                            self.state.ai_busy = false;
                            self.state.signature_busy = false;
                            self.state.app_update_busy = false;
                            if !matches!(
                                ev.tag,
                                RequestTag::PollStatus | RequestTag::PollScanProgress
                            ) {
                                self.state.add_toast(
                                    format!("Erreur ({})", code),
                                    message,
                                    ToastLevel::Error,
                                    code.eq_ignore_ascii_case("CRITICAL"),
                                );
                            }
                        }
                        IpcResponse::Ok { data } => {
                            self.complete_action(ev.tag, &ev.request, data);
                        }
                    }
                }
            }
        }
    }

    fn handle_ipc_payload(&mut self, tag: RequestTag, payload: IpcPayload) {
        match (tag, payload) {
            (RequestTag::ExportReport { output_path }, IpcPayload::ReportContent { content, .. }) => {
                match std::fs::write(&output_path, content) {
                    Ok(()) => {
                        self.state.add_toast(
                            "Rapport exporté",
                            format!("Rapport enregistré dans {}", output_path),
                            ToastLevel::Success,
                            false,
                        );
                    }
                    Err(e) => {
                        self.state.add_toast(
                            "Erreur export rapport",
                            format!("Écriture impossible ({}) : {}", output_path, e),
                            ToastLevel::Error,
                            false,
                        );
                    }
                }
            }
            (_, IpcPayload::ReportContent { .. }) => {}
            (tag, IpcPayload::Status(s)) => {
                if let Some(upd) = s.app_update.clone() {
                    self.state.app_update_info = Some(upd);
                }
                self.state.status = Some(s);
                if !matches!(tag, RequestTag::PollStatus) {
                    self.ipc.send(RequestTag::LoadConfig, IpcRequest::GetConfig);
                }
            }
            (_, IpcPayload::Config(cfg)) => {
                self.state.apply_loaded_config(cfg);
            }
            (_, IpcPayload::ScanProgress(prog)) => {
                let prev_threats = self.state.scan_progress.threats.len();
                let new_threats = prog.threats.len();
                if new_threats > prev_threats {
                    self.state.add_toast(
                        "Menace détectée",
                        format!(
                            "{} menace(s) détectée(s) pendant l'analyse. Consultez l'onglet Analyses pour isoler en quarantaine.",
                            new_threats
                        ),
                        ToastLevel::Warning,
                        true,
                    );
                }
                self.state.scan_progress = prog;
            }
            (_, IpcPayload::QuarantineList(list)) => {
                self.state.quarantine = list;
            }
            (_, IpcPayload::QuarantineItem(_)) => {
                self.ipc
                    .send(RequestTag::LoadQuarantine, IpcRequest::ListQuarantine);
                self.ipc
                    .send(RequestTag::PollScanProgress, IpcRequest::GetScanProgress);
                self.ipc.send(RequestTag::PollStatus, IpcRequest::GetStatus);
            }
            (_, IpcPayload::BehaviorAlerts(alerts)) => {
                self.state.behavior_alerts = alerts;
            }
            (_, IpcPayload::History(events)) => {
                self.state.history = events;
            }
            (_, IpcPayload::SignatureDb(sig)) => {
                self.state.signature_busy = false;
                self.state.signature_feedback = Some(format!(
                    "Base v{} active ({} YARA-X, {} SHA-256).",
                    sig.version, sig.yara_rules_count, sig.hash_signatures_count
                ));
                self.state.add_toast(
                    "Base de signatures",
                    format!("Base mise à jour : v{} (slot {}).", sig.version, sig.active_slot),
                    ToastLevel::Success,
                    false,
                );
                self.ipc.send(RequestTag::PollStatus, IpcRequest::GetStatus);
            }
            (_, IpcPayload::DetectedAiServers(servers)) => {
                self.state.ai_busy = false;
                let count = servers.len();
                self.state.ai_detected_servers = servers;
                self.state.add_toast(
                    "Détection IA locale",
                    if count > 0 {
                        format!("{} serveur(s) IA local(aux) détecté(s).", count)
                    } else {
                        "Aucun serveur Ollama ou LM Studio actif détecté sur 127.0.0.1.".to_string()
                    },
                    if count > 0 {
                        ToastLevel::Success
                    } else {
                        ToastLevel::Info
                    },
                    false,
                );
            }
            (_, IpcPayload::AiModels(models)) => {
                self.state.ai_busy = false;
                let count = models.len();
                self.state.ai_models = models;
                self.state.add_toast(
                    "Modèles IA",
                    format!("{} modèle(s) récupéré(s).", count),
                    ToastLevel::Info,
                    false,
                );
            }
            (_, IpcPayload::AiTest(res)) => {
                self.state.ai_busy = false;
                if !res.models_found.is_empty() {
                    self.state.ai_models = res.models_found.clone();
                }
                let ok = res.ok;
                let msg = res.message.clone();
                self.state.ai_test_result = Some(res);
                self.state.add_toast(
                    if ok {
                        "Test IA réussi"
                    } else {
                        "Test IA échoué"
                    },
                    msg,
                    if ok {
                        ToastLevel::Success
                    } else {
                        ToastLevel::Warning
                    },
                    false,
                );
            }
            (RequestTag::BuildAiPreview { threat }, IpcPayload::AiPreview(preview)) => {
                self.state.ai_busy = false;
                if preview.is_remote {
                    self.state.active_modal = Some(ActiveModal::RemoteAiConsent(
                        RemoteAiConsentModal {
                            threat,
                            preview,
                            accepted_checkbox: false,
                        },
                    ));
                } else {
                    self.state.ai_busy = true;
                    self.ipc.send(
                        RequestTag::ExplainWithAi,
                        IpcRequest::ExplainThreatWithAi {
                            threat,
                            user_confirmed_remote: false,
                        },
                    );
                }
            }
            (_, IpcPayload::AiExplanation(expl)) => {
                self.state.ai_busy = false;
                self.state.ai_explanation = Some(expl);
                self.state.add_toast(
                    "Explication IA prête",
                    "Le résumé pédagogique a été généré (verdict du moteur conservé).",
                    ToastLevel::Success,
                    false,
                );
            }
            (RequestTag::ExportReport { output_path }, IpcPayload::Ack { message }) => {
                self.state.add_toast(
                    "Rapport exporté",
                    format!("{} ({})", message, output_path),
                    ToastLevel::Success,
                    false,
                );
            }
            (RequestTag::UserAction { label }, IpcPayload::Ack { message }) => {
                self.state.add_toast(label, message, ToastLevel::Success, false);
                self.refresh_all_data();
            }
            (_, IpcPayload::Ack { message }) => {
                self.state
                    .add_toast("Information", message, ToastLevel::Info, false);
                self.refresh_all_data();
            }
            (_, IpcPayload::SingleScanResult(det)) => {
                if let Some(d) = det {
                    self.state.add_toast(
                        "Menace détectée",
                        format!("{} ({})", d.threat_name, d.file_path),
                        ToastLevel::Warning,
                        true,
                    );
                } else {
                    self.state.add_toast(
                        "Fichier sain",
                        "Aucune menace détectée dans le fichier analysé.",
                        ToastLevel::Success,
                        false,
                    );
                }
                self.ipc
                    .send(RequestTag::PollScanProgress, IpcRequest::GetScanProgress);
            }
            (_, IpcPayload::Pong { .. }) => {}
            (tag, IpcPayload::AppUpdate(info)) => {
                self.state.app_update_busy = false;
                let has_update = info.update_available;
                let latest = info.latest_version.clone();
                let downloaded = info.downloaded_installer_path.clone();
                self.state.app_update_info = Some(info);
                if let Some(path) = downloaded {
                    self.state.add_toast(
                        "Mise à jour vérifiée (SHA-256)",
                        format!("Installeur v{} prêt : {}", latest, path),
                        ToastLevel::Success,
                        false,
                    );
                } else if matches!(tag, RequestTag::CheckAppUpdate) {
                    if has_update {
                        self.state.add_toast(
                            "Nouvelle version disponible",
                            format!("Tanox CyberShield v{} est disponible sur GitHub Releases.", latest),
                            ToastLevel::Info,
                            false,
                        );
                    } else {
                        self.state.add_toast(
                            "Logiciel à jour",
                            format!("Vous utilisez déjà la dernière version (v{}).", latest),
                            ToastLevel::Success,
                            false,
                        );
                    }
                }
            }
            (_, IpcPayload::AiPreview(_)) => {
                self.state.ai_busy = false;
            }
        }
    }

    fn process_ui_actions(&mut self) {
        let actions: Vec<UiAction> = self.state.pending_actions.drain(..).collect();
        for action in actions {
            match action {
                UiAction::RefreshAll => {
                    self.refresh_all_data();
                }
                UiAction::StartServiceElevated => match ipc_client::launch_start_service_elevated()
                {
                    Ok(()) => {
                        self.state.add_toast(
                            "Démarrage du service demandé",
                            "Le service TanoxCyberShieldSvc démarre. Reconnexion automatique en cours...",
                            ToastLevel::Info,
                            false,
                        );
                        self.last_status_poll = Instant::now() - Duration::from_secs(2);
                    }
                    Err(e) => {
                        self.state
                            .add_toast("Démarrage du service", e, ToastLevel::Warning, false);
                    }
                },
                UiAction::ToggleModule { module, enabled } => {
                    let label = format!(
                        "{} {}",
                        if enabled { "Activation" } else { "Désactivation" },
                        module.label_fr()
                    );
                    self.ipc.send(
                        RequestTag::UserAction { label },
                        IpcRequest::SetModuleEnabled { module, enabled },
                    );
                }
                UiAction::PauseProtection { duration, modules } => {
                    let label = format!("Mise en pause ({})", duration.label_fr());
                    self.ipc.send(
                        RequestTag::UserAction { label },
                        IpcRequest::PauseProtection { duration, modules },
                    );
                }
                UiAction::ResumeProtection => {
                    self.ipc.send(
                        RequestTag::UserAction {
                            label: "Réactivation de la protection".to_string(),
                        },
                        IpcRequest::ResumeProtection,
                    );
                }
                UiAction::SetGameMode(enabled) => {
                    self.ipc.send(
                        RequestTag::UserAction {
                            label: if enabled {
                                "Mode Jeu activé".to_string()
                            } else {
                                "Mode Jeu désactivé".to_string()
                            },
                        },
                        IpcRequest::SetGameMode { enabled },
                    );
                }
                UiAction::StartScan { scan_type, targets } => {
                    self.ipc.send(
                        RequestTag::UserAction {
                            label: scan_type.label_fr().to_string(),
                        },
                        IpcRequest::StartScan { scan_type, targets },
                    );
                    self.ipc
                        .send(RequestTag::PollScanProgress, IpcRequest::GetScanProgress);
                }
                UiAction::PauseScan => {
                    self.ipc.send(
                        RequestTag::UserAction {
                            label: "Analyse mise en pause".to_string(),
                        },
                        IpcRequest::PauseScan,
                    );
                }
                UiAction::ResumeScan => {
                    self.ipc.send(
                        RequestTag::UserAction {
                            label: "Reprise de l'analyse".to_string(),
                        },
                        IpcRequest::ResumeScan,
                    );
                }
                UiAction::StopScan => {
                    self.ipc.send(
                        RequestTag::UserAction {
                            label: "Arrêt de l'analyse".to_string(),
                        },
                        IpcRequest::StopScan,
                    );
                }
                UiAction::QuarantineThreat(threat) => {
                    self.ipc.send(
                        RequestTag::UserAction {
                            label: "Mise en quarantaine".to_string(),
                        },
                        IpcRequest::QuarantineFile {
                            file_path: threat.file_path,
                            threat_name: threat.threat_name,
                            severity: threat.severity,
                            reason: threat.reason,
                        },
                    );
                }
                UiAction::OpenRestoreQuarantineModal(entry) => {
                    self.state.active_modal =
                        Some(ActiveModal::RestoreQuarantine(RestoreQuarantineModal {
                            entry,
                        }));
                }
                UiAction::OpenDeleteQuarantineModal(entry) => {
                    self.state.active_modal =
                        Some(ActiveModal::DeleteQuarantine(DeleteQuarantineModal {
                            entry,
                            confirmed_checkbox: false,
                        }));
                }
                UiAction::SaveSchedules(schedules) => {
                    self.ipc.send(
                        RequestTag::UserAction {
                            label: "Enregistrement de la planification".to_string(),
                        },
                        IpcRequest::UpdateSchedules { schedules },
                    );
                }
                UiAction::RefreshBehaviorAlerts => {
                    self.ipc.send(
                        RequestTag::LoadBehaviorAlerts,
                        IpcRequest::ListBehaviorAlerts { limit: 150 },
                    );
                }
                UiAction::RefreshHistory => {
                    self.ipc
                        .send(RequestTag::LoadHistory, IpcRequest::ListHistory { limit: 200 });
                }
                UiAction::AddExclusion(exclusion) => {
                    self.ipc.send(
                        RequestTag::UserAction {
                            label: "Ajout d'exclusion".to_string(),
                        },
                        IpcRequest::AddExclusion { exclusion },
                    );
                }
                UiAction::RemoveExclusion(exclusion) => {
                    self.ipc.send(
                        RequestTag::UserAction {
                            label: "Suppression d'exclusion".to_string(),
                        },
                        IpcRequest::RemoveExclusion { exclusion },
                    );
                }
                UiAction::ExportReport {
                    format,
                    output_path,
                } => {
                    self.ipc.send(
                        RequestTag::ExportReport { output_path },
                        IpcRequest::ExportReport { format },
                    );
                }
                UiAction::DetectLocalAiServers => {
                    self.state.ai_busy = true;
                    self.ipc
                        .send(RequestTag::DetectAiServers, IpcRequest::DetectLocalAiServers);
                }
                UiAction::ListAiModels {
                    provider,
                    endpoint_url,
                    api_key_override,
                } => {
                    self.state.ai_busy = true;
                    self.ipc.send(
                        RequestTag::ListAiModels,
                        IpcRequest::ListAiModels {
                            provider,
                            endpoint_url,
                            api_key_override,
                        },
                    );
                }
                UiAction::TestAiConnection {
                    provider,
                    endpoint_url,
                    model,
                    api_key_override,
                } => {
                    self.state.ai_busy = true;
                    self.ipc.send(
                        RequestTag::TestAiConnection,
                        IpcRequest::TestAiConnection {
                            provider,
                            endpoint_url,
                            model,
                            api_key_override,
                        },
                    );
                }
                UiAction::SaveAiConfig {
                    new_api_key_plain,
                    clear_api_key,
                } => {
                    let mut cfg = self.state.config.clone();
                    if !clear_api_key {
                        cfg.ai = self.state.ai_draft.clone();
                    }
                    self.ipc.send(
                        RequestTag::SaveAi,
                        IpcRequest::UpdateConfig {
                            config: cfg,
                            new_api_key_plain,
                            clear_api_key,
                        },
                    );
                }
                UiAction::RequestAiExplanation(threat) => {
                    self.state.ai_busy = true;
                    let is_local = is_loopback_endpoint(&self.state.config.ai.endpoint_url);
                    if is_local {
                        self.ipc.send(
                            RequestTag::ExplainWithAi,
                            IpcRequest::ExplainThreatWithAi {
                                threat,
                                user_confirmed_remote: false,
                            },
                        );
                    } else {
                        // Always request exact JSON preview before sending to any remote API!
                        self.ipc.send(
                            RequestTag::BuildAiPreview {
                                threat: threat.clone(),
                            },
                            IpcRequest::BuildAiPayloadPreview { threat },
                        );
                    }
                }
                UiAction::UpdateSignaturesNow => {
                    self.state.signature_busy = true;
                    self.ipc
                        .send(RequestTag::UpdateSignatures, IpcRequest::UpdateSignaturesNow);
                }
                UiAction::RollbackSignatures => {
                    self.state.signature_busy = true;
                    self.ipc
                        .send(RequestTag::RollbackSignatures, IpcRequest::RollbackSignatures);
                }
                UiAction::CheckAppUpdate => {
                    self.state.app_update_busy = true;
                    self.ipc
                        .send(RequestTag::CheckAppUpdate, IpcRequest::CheckAppUpdate);
                }
                UiAction::DownloadAppUpdate => {
                    self.state.app_update_busy = true;
                    self.ipc
                        .send(RequestTag::DownloadAppUpdate, IpcRequest::DownloadAppUpdate);
                }
                UiAction::LaunchDownloadedInstaller(path) => {
                    #[cfg(windows)]
                    {
                        let expected = self
                            .state
                            .app_update_info
                            .as_ref()
                            .and_then(|u| u.expected_sha256.as_deref());
                        let verified = expected.and_then(|exp| {
                            use sha2::Digest;
                            let mut file = std::fs::File::open(&path).ok()?;
                            let mut hasher = sha2::Sha256::new();
                            std::io::copy(&mut file, &mut hasher).ok()?;
                            let actual = hex::encode(hasher.finalize());
                            Some(actual.eq_ignore_ascii_case(exp))
                        });
                        if verified != Some(true) {
                            self.state.add_toast(
                                "Vérification SHA-256 échouée",
                                "L'empreinte de l'installeur ne correspond plus au SHA-256 attendu. Lancement bloqué.",
                                ToastLevel::Error,
                                true,
                            );
                        } else {
                            match std::process::Command::new(&path).spawn() {
                                Ok(_) => self.state.add_toast(
                                    "Installation lancée",
                                    "L'installeur vérifié (SHA-256) a été lancé.",
                                    ToastLevel::Info,
                                    false,
                                ),
                                Err(e) => self.state.add_toast(
                                    "Erreur lancement installeur",
                                    format!("Impossible de lancer {} : {}", path, e),
                                    ToastLevel::Error,
                                    true,
                                ),
                            }
                        }
                    }
                    #[cfg(not(windows))]
                    {
                        self.state.add_toast(
                            "Archive vérifiée prête",
                            format!("Archive téléchargée et vérifiée (SHA-256) : {}", path),
                            ToastLevel::Info,
                            false,
                        );
                    }
                }
                UiAction::SaveAutoUpdateConfig {
                    auto_signatures,
                    auto_app,
                    interval_hours,
                } => {
                    let mut cfg = self.state.config.clone();
                    cfg.auto_update_signatures = auto_signatures;
                    cfg.auto_check_app_updates = auto_app;
                    cfg.auto_update_interval_hours = interval_hours.clamp(1, 168);
                    self.ipc.send(
                        RequestTag::UserAction {
                            label: "Mises à jour automatiques".to_string(),
                        },
                        IpcRequest::UpdateConfig {
                            config: cfg,
                            new_api_key_plain: None,
                            clear_api_key: false,
                        },
                    );
                }
                UiAction::SaveClamAvConfig => {
                    let mut cfg = self.state.config.clone();
                    cfg.clamav.enabled = self.state.clamav_enabled_draft;
                    let bin = self.state.clamav_binary_draft.trim().to_string();
                    cfg.clamav.binary_path = if bin.is_empty() { None } else { Some(bin) };
                    self.ipc.send(
                        RequestTag::UserAction {
                            label: "Enregistrement ClamAV".to_string(),
                        },
                        IpcRequest::UpdateConfig {
                            config: cfg,
                            new_api_key_plain: None,
                            clear_api_key: false,
                        },
                    );
                }
                UiAction::ShowToast {
                    title,
                    message,
                    level,
                    critical,
                } => {
                    self.state.add_toast(title, message, level, critical);
                }
            }
        }
    }

    fn show_top_status_banners(&mut self, ctx: &egui::Context) {
        // 1. Offline service banner
        if !self.state.service_online {
            egui::TopBottomPanel::top("banner_service_offline")
                .frame(
                    Frame::new()
                        .fill(DANGER_SOFT)
                        .stroke(Stroke::new(1.5_f32, DANGER_RED))
                        .inner_margin(Margin::symmetric(16, 10)),
                )
                .show(ctx, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        theme::status_badge(ui, "SERVICE HORS LIGNE", DANGER_RED);
                        ui.label(
                            RichText::new("Le service moteur TanoxCyberShieldSvc ne répond pas. L'interface reste utilisable mais la surveillance en arrière-plan est arrêtée.")
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.add(theme::secondary_button("Réessayer")).clicked() {
                                self.state.push_action(UiAction::RefreshAll);
                            }
                            if ui
                                .add(theme::danger_button("Démarrer le service (Admin)"))
                                .clicked()
                            {
                                self.state.push_action(UiAction::StartServiceElevated);
                            }
                        });
                    });
                });
            return;
        }

        // 2. Very visible Protection Paused or Disabled banner
        if let Some(status) = self.state.status.clone() {
            let mut stopped_parts: Vec<String> = Vec::new();
            if !status.realtime_active {
                stopped_parts.push("Temps réel".to_string());
            }
            if !status.behavior_active {
                stopped_parts.push("Comportements".to_string());
            }
            if !status.web_local_active {
                stopped_parts.push("Réseau/Web local".to_string());
            }

            let is_paused = !status.paused_modules.is_empty()
                || status.pause_until.is_some()
                || status.pause_until_reboot;

            if is_paused || !stopped_parts.is_empty() {
                let is_critical = stopped_parts.len() == 3;
                let (bg, border, badge) = if is_critical {
                    (DANGER_SOFT, DANGER_RED, "PROTECTION DÉSACTIVÉE")
                } else {
                    (WARNING_SOFT, WARNING_AMBER, "PROTECTION EN PAUSE / PARTIELLE")
                };

                let until_str = if status.pause_until_reboot {
                    " (jusqu'au prochain redémarrage)".to_string()
                } else if let Some(dt) = status.pause_until {
                    format!(" (jusqu'à {})", theme::format_datetime_local(dt))
                } else {
                    String::new()
                };

                let paused_names: Vec<&str> = status
                    .paused_modules
                    .iter()
                    .map(|m| m.label_fr())
                    .collect();

                let detail = if !paused_names.is_empty() {
                    format!(
                        "Bouclier(s) en pause : {}{}.",
                        paused_names.join(", "),
                        until_str
                    )
                } else {
                    format!(
                        "Bouclier(s) arrêté(s) : {}{}.",
                        stopped_parts.join(", "),
                        until_str
                    )
                };

                egui::TopBottomPanel::top("banner_protection_paused")
                    .frame(
                        Frame::new()
                            .fill(bg)
                            .stroke(Stroke::new(1.5_f32, border))
                            .inner_margin(Margin::symmetric(16, 10)),
                    )
                    .show(ctx, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            theme::status_badge(ui, badge, border);
                            ui.label(RichText::new(detail).strong().color(TEXT_PRIMARY));
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui
                                        .add(theme::success_button("Réactiver la protection"))
                                        .clicked()
                                    {
                                        self.state.push_action(UiAction::ResumeProtection);
                                    }
                                },
                            );
                        });
                    });
            }
        }
    }

    fn show_sidebar(&mut self, ctx: &egui::Context) {
        egui::SidePanel::left("sidebar_nav")
            .resizable(false)
            .exact_width(210.0)
            .frame(
                Frame::new()
                    .fill(BG_SIDEBAR)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .inner_margin(Margin::symmetric(12, 16)),
            )
            .show(ctx, |ui| {
                // Compact brand header with crisp vector shield logo
                let brand_shield_color = if !self.state.service_online {
                    DANGER_RED
                } else {
                    PRIMARY_SKY
                };
                let brand_shield_state = if !self.state.service_online {
                    ShieldState::Alert
                } else {
                    ShieldState::Protected
                };

                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 10.0;
                    theme::draw_shield_icon(ui, 30.0, brand_shield_color, brand_shield_state);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.label(
                            RichText::new("Tanox")
                                .size(14.5)
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        ui.label(
                            RichText::new("CyberShield")
                                .size(11.5)
                                .color(PRIMARY_SKY),
                        );
                    });
                });

                ui.add_space(14.0);
                ui.separator();
                ui.add_space(10.0);

                // 7 crisp navigation buttons
                let quarantine_count = self.state.quarantine.len();
                let alerts_count = self.state.behavior_alerts.len();

                for tab in Tab::ALL {
                    let (label, icon) = match tab {
                        Tab::Dashboard => ("Tableau de bord", NavIcon::Shield),
                        Tab::Scanner => ("Analyses", NavIcon::Scan),
                        Tab::Quarantine => ("Quarantaine", NavIcon::Lock),
                        Tab::Behavior => ("Comportement", NavIcon::Activity),
                        Tab::AiPanel => ("Assistant IA", NavIcon::Sparkle),
                        Tab::History => ("Historique", NavIcon::Clock),
                        Tab::Settings => ("Paramètres", NavIcon::Sliders),
                    };
                    let selected = self.state.active_tab == tab;
                    let badge = match tab {
                        Tab::Quarantine if quarantine_count > 0 => {
                            Some((quarantine_count, WARNING_AMBER))
                        }
                        Tab::Behavior if alerts_count > 0 => Some((alerts_count, PRIMARY_SKY)),
                        _ => None,
                    };

                    let resp = theme::sidebar_nav_button(ui, label, icon, selected, badge)
                        .on_hover_text(format!("{} ({})", tab.label_fr(), tab.shortcut_hint()));
                    if resp.clicked() {
                        self.state.active_tab = tab;
                    }
                    ui.add_space(3.0);
                }

                // Bottom compact status footer
                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    ui.horizontal(|ui| {
                        let dot_col = if self.state.service_online {
                            SUCCESS_GREEN
                        } else {
                            DANGER_RED
                        };
                        let (rect, _) =
                            ui.allocate_exact_size(Vec2::splat(8.0), egui::Sense::hover());
                        ui.painter().circle_filled(rect.center(), 4.0, dot_col);
                        ui.label(
                            RichText::new(if self.state.service_online {
                                "Moteur actif"
                            } else {
                                "Hors ligne"
                            })
                            .size(11.5)
                            .strong()
                            .color(if self.state.service_online {
                                SUCCESS_GREEN
                            } else {
                                DANGER_RED
                            }),
                        );
                        ui.with_layout(
                            egui::Layout::right_to_left(egui::Align::Center),
                            |ui| {
                                ui.label(
                                    RichText::new(format!("v{}", env!("CARGO_PKG_VERSION")))
                                        .size(11.0)
                                        .color(TEXT_MUTED),
                                );
                            },
                        );
                    });

                    ui.add_space(6.0);
                    ui.separator();

                    if self.state.is_game_mode() {
                        ui.add_space(4.0);
                        theme::status_pill(ui, "Mode Jeu actif", PRIMARY_SKY);
                    }
                    if self.pending_elevated_result.is_some() {
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label(
                                RichText::new("Validation UAC...")
                                    .size(11.5)
                                    .color(WARNING_AMBER),
                            );
                        });
                    }
                });
            });
    }

    fn show_modals(&mut self, ctx: &egui::Context) {
        let Some(modal) = self.state.active_modal.clone() else {
            return;
        };

        // Dim backdrop
        let screen = ctx.screen_rect();
        egui::Area::new(egui::Id::new("modal_backdrop"))
            .fixed_pos(screen.min)
            .order(egui::Order::Middle)
            .show(ctx, |ui| {
                let (rect, _) = ui.allocate_exact_size(screen.size(), egui::Sense::click());
                ui.painter().rect_filled(
                    rect,
                    CornerRadius::ZERO,
                    Color32::from_rgba_unmultiplied(0, 0, 0, 165),
                );
            });

        match modal {
            ActiveModal::UacConfirm(uac) => {
                egui::Window::new(&uac.title)
                    .collapsible(false)
                    .resizable(false)
                    .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                    .default_width(480.0)
                    .max_width(480.0)
                    .frame(theme::modal_frame())
                    .order(egui::Order::Foreground)
                    .show(ctx, |ui| {
                        theme::status_badge(ui, "Protection anti-altération (UAC)", WARNING_AMBER);
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new("Confirmation administrateur Windows requise")
                                .size(16.0)
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        ui.add_space(4.0);
                        ui.label(RichText::new(&uac.description).size(13.0).color(TEXT_SECONDARY));
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(
                                "Pour empêcher un programme malveillant de couper votre protection silencieusement, Windows va vous demander une confirmation UAC uniquement pour cette commande.",
                            )
                            .size(12.5)
                            .color(TEXT_SECONDARY),
                        );
                        ui.add_space(14.0);
                        ui.horizontal(|ui| {
                            if ui
                                .add(theme::primary_button("Confirmer avec UAC (Administrateur)"))
                                .clicked()
                            {
                                match ipc_client::launch_elevated_ipc(
                                    self.ipc.pipe_name(),
                                    &uac.request,
                                ) {
                                    Ok(reply) => {
                                        self.pending_elevated_result = Some(PendingElevation {
                                            reply,
                                            started: Instant::now(),
                                            action: uac.clone(),
                                        });
                                        self.state.active_modal = None;
                                    }
                                    Err(err) => {
                                        self.state.active_modal = None;
                                        self.state.add_toast(
                                            "Élévation UAC",
                                            err,
                                            ToastLevel::Warning,
                                            false,
                                        );
                                    }
                                }
                            }
                            if ui.add(theme::secondary_button("Annuler")).clicked() {
                                self.state.active_modal = None;
                            }
                        });
                    });
            }

            ActiveModal::RestoreQuarantine(restore) => {
                egui::Window::new("Restaurer depuis la quarantaine")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                    .default_width(480.0)
                    .max_width(480.0)
                    .frame(theme::modal_frame())
                    .order(egui::Order::Foreground)
                    .show(ctx, |ui| {
                        theme::status_badge(ui, "Restauration sécurisée", WARNING_AMBER);
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(format!(
                                "Restaurer « {} » à son emplacement d'origine ?",
                                restore.entry.file_name
                            ))
                            .size(15.5)
                            .strong()
                            .color(TEXT_PRIMARY),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(format!("Destination : {}", restore.entry.original_path))
                                .size(12.0)
                                .monospace()
                                .color(ACCENT_CYAN),
                        );
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(
                                "Ne restaurez ce fichier que si vous êtes certain qu'il s'agit d'un faux positif. Une confirmation administrateur (UAC) sera demandée.",
                            )
                            .size(12.5)
                            .color(TEXT_SECONDARY),
                        );
                        ui.add_space(14.0);
                        ui.horizontal(|ui| {
                            if ui.add(theme::warning_button("Restaurer le fichier")).clicked() {
                                let id = restore.entry.id.clone();
                                self.state.active_modal = None;
                                self.ipc.send(
                                    RequestTag::UserAction {
                                        label: "Restauration quarantaine".to_string(),
                                    },
                                    IpcRequest::RestoreQuarantine { id },
                                );
                            }
                            if ui.add(theme::secondary_button("Annuler")).clicked() {
                                self.state.active_modal = None;
                            }
                        });
                    });
            }

            ActiveModal::DeleteQuarantine(mut del) => {
                let mut keep_open = true;
                let mut do_delete = false;

                egui::Window::new("Double confirmation — Suppression définitive")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                    .default_width(500.0)
                    .max_width(500.0)
                    .frame(theme::modal_frame())
                    .order(egui::Order::Foreground)
                    .show(ctx, |ui| {
                        theme::status_badge(ui, "ACTION IRRÉVERSIBLE", DANGER_RED);
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(format!(
                                "Supprimer définitivement « {} » ?",
                                del.entry.file_name
                            ))
                            .size(15.5)
                            .strong()
                            .color(DANGER_RED),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(format!(
                                "Menace : {} • Chemin d'origine : {}",
                                del.entry.threat_name, del.entry.original_path
                            ))
                            .size(12.0)
                            .color(TEXT_SECONDARY),
                        );
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            theme::modern_toggle(ui, &mut del.confirmed_checkbox);
                            ui.label(
                                RichText::new(
                                    "Je confirme vouloir détruire définitivement ce fichier isolé (irréversible).",
                                )
                                .size(12.5)
                                .color(TEXT_PRIMARY),
                            );
                        });
                        ui.add_space(14.0);
                        ui.horizontal(|ui| {
                            if ui
                                .add_enabled(
                                    del.confirmed_checkbox,
                                    theme::danger_button("Supprimer définitivement"),
                                )
                                .clicked()
                            {
                                do_delete = true;
                                keep_open = false;
                            }
                            if ui.add(theme::secondary_button("Annuler")).clicked() {
                                keep_open = false;
                            }
                        });
                    });

                if do_delete {
                    let id = del.entry.id.clone();
                    let confirm_token = format!("DELETE:{}", id);
                    self.state.active_modal = None;
                    self.ipc.send(
                        RequestTag::UserAction {
                            label: "Suppression quarantaine".to_string(),
                        },
                        IpcRequest::DeleteQuarantineConfirmed { id, confirm_token },
                    );
                } else if keep_open {
                    self.state.active_modal = Some(ActiveModal::DeleteQuarantine(del));
                } else {
                    self.state.active_modal = None;
                }
            }

            ActiveModal::RemoteAiConsent(mut consent) => {
                let mut keep_open = true;
                let mut confirmed_send = false;

                egui::Window::new("Consentement explicite — API IA distante")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                    .default_width(600.0)
                    .max_width(600.0)
                    .frame(theme::modal_frame())
                    .order(egui::Order::Foreground)
                    .show(ctx, |ui| {
                        theme::status_badge(ui, "API EN LIGNE (NON LOCALE)", WARNING_AMBER);
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new("Aperçu exact des métadonnées techniques qui seront envoyées")
                                .size(15.5)
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        ui.label(
                            RichText::new(format!(
                                "Destination : {} • Modèle : {}",
                                consent.preview.endpoint_url, consent.preview.model
                            ))
                            .size(12.0)
                            .monospace()
                            .color(ACCENT_CYAN),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(&consent.preview.privacy_notice)
                                .size(12.0)
                                .color(TEXT_SECONDARY),
                        );
                        ui.add_space(6.0);

                        Frame::new()
                            .fill(BG_INPUT)
                            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(Margin::same(10))
                            .show(ui, |ui| {
                                ScrollArea::vertical().max_height(210.0).show(ui, |ui| {
                                    ui.label(
                                        RichText::new(&consent.preview.payload_json)
                                            .size(11.5)
                                            .monospace()
                                            .color(TEXT_PRIMARY),
                                    );
                                });
                            });

                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            theme::modern_toggle(ui, &mut consent.accepted_checkbox);
                            ui.label(
                                RichText::new(
                                    "J'ai vérifié cet aperçu JSON (aucun fichier entier, utilisateur <USER> masqué) et j'autorise cet envoi.",
                                )
                                .size(12.5)
                                .color(TEXT_PRIMARY),
                            );
                        });
                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            if ui
                                .add_enabled(
                                    consent.accepted_checkbox,
                                    theme::primary_button(
                                        "J'accepte d'envoyer ces métadonnées techniques",
                                    ),
                                )
                                .clicked()
                            {
                                confirmed_send = true;
                                keep_open = false;
                            }
                            if ui.add(theme::secondary_button("Refuser et annuler")).clicked() {
                                keep_open = false;
                            }
                        });
                    });

                if confirmed_send {
                    self.state.active_modal = None;
                    self.state.ai_busy = true;
                    self.ipc.send(
                        RequestTag::ExplainWithAi,
                        IpcRequest::ExplainThreatWithAi {
                            threat: consent.threat,
                            user_confirmed_remote: true,
                        },
                    );
                } else if keep_open {
                    self.state.active_modal = Some(ActiveModal::RemoteAiConsent(consent));
                } else {
                    self.state.active_modal = None;
                }
            }
        }
    }

    fn show_toasts(&mut self, ctx: &egui::Context) {
        self.state.prune_toasts();
        if self.state.toasts.is_empty() {
            return;
        }

        let mut dismiss_id: Option<u64> = None;

        egui::Area::new(egui::Id::new("toast_overlay"))
            .anchor(Align2::RIGHT_BOTTOM, Vec2::new(-18.0, -18.0))
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                ui.set_max_width(360.0);
                ui.vertical(|ui| {
                    for toast in &self.state.toasts {
                        let accent = match toast.level {
                            ToastLevel::Info => ACCENT_CYAN,
                            ToastLevel::Success => SUCCESS_GREEN,
                            ToastLevel::Warning => WARNING_AMBER,
                            ToastLevel::Error => DANGER_RED,
                        };
                        Frame::new()
                            .fill(BG_CARD_ALT)
                            .stroke(Stroke::new(1.3_f32, accent))
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(Margin::same(12))
                            .show(ui, |ui| {
                                ui.set_min_width(300.0);
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(&toast.title)
                                            .size(13.0)
                                            .strong()
                                            .color(accent),
                                    );
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui.small_button("×").clicked() {
                                                dismiss_id = Some(toast.id);
                                            }
                                        },
                                    );
                                });
                                ui.label(
                                    RichText::new(&toast.message)
                                        .size(12.0)
                                        .color(TEXT_PRIMARY),
                                );
                            });
                        ui.add_space(6.0);
                    }
                });
            });

        if let Some(id) = dismiss_id {
            self.state.toasts.retain(|t| t.id != id);
        }
    }
}

impl eframe::App for CyberShieldApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.did_initial_load {
            self.trigger_initial_load();
        }

        self.poll_tray_and_close(ctx);
        self.handle_keyboard_shortcuts(ctx);
        self.poll_timers();
        self.process_ipc_events();

        // Keep periodic refresh alive without burning CPU
        let repaint_delay = if matches!(self.state.scan_progress.status, ScanStatus::Running)
            || self.pending_elevated_result.is_some()
        {
            Duration::from_millis(250)
        } else {
            Duration::from_millis(600)
        };
        ctx.request_repaint_after(repaint_delay);

        // Top banners (Service Offline / Protection Paused or Disabled)
        self.show_top_status_banners(ctx);

        // Left navigation sidebar
        self.show_sidebar(ctx);

        // Main content area
        egui::CentralPanel::default()
            .frame(Frame::new().fill(BG_DARK).inner_margin(Margin::same(20)))
            .show(ctx, |ui| {
                ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| match self.state.active_tab {
                        Tab::Dashboard => views::dashboard::show(ui, &mut self.state),
                        Tab::Scanner => views::scanner::show(ui, &mut self.state),
                        Tab::Quarantine => views::quarantine::show(ui, &mut self.state),
                        Tab::Behavior => views::behavior::show(ui, &mut self.state),
                        Tab::AiPanel => views::ai_panel::show(ui, &mut self.state),
                        Tab::History => views::history::show(ui, &mut self.state),
                        Tab::Settings => views::settings::show(ui, &mut self.state),
                    });
            });

        // Modals & floating toasts
        self.show_modals(ctx);
        self.show_toasts(ctx);

        // Dispatch queued UI actions to the non-blocking IPC worker
        self.process_ui_actions();
    }
}

fn load_logo_texture(ctx: &egui::Context) -> Option<TextureHandle> {
    let img = image::load_from_memory(tray::LOGO_PNG_BYTES).ok()?;
    let rgba = img.to_rgba8();
    let size = [rgba.width() as usize, rgba.height() as usize];
    let color_image = egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
    Some(ctx.load_texture(
        "tanox_logo",
        color_image,
        egui::TextureOptions::LINEAR,
    ))
}

#[allow(dead_code)]
fn _unused_card_ref() -> Color32 {
    BG_CARD
}

#[cfg(test)]
mod tests {
    use super::*;
    use cybershield_common::models::{AiProvider, AiTestResult};

    fn test_app() -> CyberShieldApp {
        CyberShieldApp {
            state: AppState::new(),
            ipc: IpcWorker::spawn(String::new()),
            tray: None,
            logo_texture: None,
            last_status_poll: Instant::now(),
            last_scan_poll: Instant::now(),
            allow_quit: false,
            startup_scan_path: None,
            did_initial_load: true,
            pending_elevated_result: None,
        }
    }

    #[test]
    fn ai_failure_does_not_turn_into_uac_success_or_erase_other_edits() {
        let mut app = test_app();
        app.state.schedules_dirty = true;
        app.state.ai_config_dirty = true;
        app.state.ai_busy = true;
        let request = IpcRequest::TestAiConnection {
            provider: AiProvider::Ollama,
            endpoint_url: String::new(),
            model: String::new(),
            api_key_override: None,
        };
        let response = AiTestResult {
            ok: false,
            message: "Indisponible".into(),
            latency_ms: 0,
            models_found: vec!["local".into()],
        };
        app.complete_action(RequestTag::TestAiConnection, &request, IpcPayload::AiTest(response));
        assert_eq!(app.state.ai_models, vec!["local"]);
        assert!(!app.state.ai_busy);
        assert!(!app.state.ai_test_result.unwrap().ok);
        assert!(app.state.schedules_dirty && app.state.ai_config_dirty);
        assert_eq!(app.state.toasts.last().unwrap().level, ToastLevel::Warning);
    }

    #[test]
    fn saving_schedule_only_resets_its_own_draft() {
        let mut app = test_app();
        app.state.schedules_dirty = true;
        app.state.ai_config_dirty = true;
        app.complete_action(
            RequestTag::UserAction { label: String::new() },
            &IpcRequest::UpdateSchedules { schedules: vec![] },
            IpcPayload::Config(Default::default()),
        );
        assert!(!app.state.schedules_dirty);
        assert!(app.state.ai_config_dirty);
    }
}
