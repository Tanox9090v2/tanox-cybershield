use crate::state::{AppState, Tab, ToastLevel, UiAction};
use crate::theme::{
    self, BG_CARD, BORDER_SUBTLE, DANGER_RED, PRIMARY_SKY, ShieldState, SUCCESS_GREEN, TEXT_MUTED,
    TEXT_PRIMARY, TEXT_SECONDARY, WARNING_AMBER,
};
use cybershield_common::models::{PauseDuration, ProtectionModule, ScanStatus, ScanType};
use egui::{Color32, CornerRadius, Frame, Margin, RichText, Stroke, Ui};

pub fn show(ui: &mut Ui, state: &mut AppState) {
    let online = state.service_online;
    let status = state.status.clone();

    let (realtime_on, behavior_on, web_on, ai_on, game_mode) = match &status {
        Some(s) => (
            s.realtime_active,
            s.behavior_active,
            s.web_local_active,
            s.ai_enabled,
            s.game_mode,
        ),
        None => (
            state.config.protection.realtime_enabled,
            state.config.protection.behavior_enabled,
            state.config.protection.web_local_enabled,
            state.config.ai.enabled,
            state.config.game_mode,
        ),
    };

    let is_paused = status
        .as_ref()
        .map(|s| !s.paused_modules.is_empty() || s.pause_until.is_some() || s.pause_until_reboot)
        .unwrap_or(false);

    let active_threats = state
        .scan_progress
        .threats
        .iter()
        .filter(|t| !t.quarantined)
        .count();

    // 1. Hero Status Card
    let (hero_title, hero_subtitle, hero_color, shield_state) = if !online {
        (
            "Service moteur hors ligne",
            "Le service TanoxCyberShieldSvc est arrêté. Démarrez-le pour activer la protection.",
            DANGER_RED,
            ShieldState::Alert,
        )
    } else if active_threats > 0 {
        (
            "Menace détectée",
            "Des fichiers suspects attendent votre action dans l'onglet Analyses.",
            DANGER_RED,
            ShieldState::Alert,
        )
    } else if is_paused {
        (
            "Protection en pause",
            "Un ou plusieurs boucliers sont temporairement suspendus.",
            WARNING_AMBER,
            ShieldState::Paused,
        )
    } else if realtime_on && behavior_on && web_on {
        (
            "Votre appareil est protégé",
            "Surveillance locale active (temps réel, comportements & réseau) — 100 % hors ligne.",
            SUCCESS_GREEN,
            ShieldState::Protected,
        )
    } else if realtime_on || behavior_on || web_on {
        (
            "Protection partielle",
            "Au moins un bouclier principal est désactivé.",
            WARNING_AMBER,
            ShieldState::Alert,
        )
    } else {
        (
            "Protection désactivée",
            "Tous les boucliers principaux sont arrêtés.",
            DANGER_RED,
            ShieldState::Alert,
        )
    };

    let hero_border = Color32::from_rgba_unmultiplied(
        hero_color.r(),
        hero_color.g(),
        hero_color.b(),
        75,
    );
    Frame::new()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, hero_border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(18))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                theme::draw_shield_icon(ui, 66.0, hero_color, shield_state);
                ui.add_space(12.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 4.0;
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(hero_title)
                                .size(21.0)
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        if let Some(s) = &status {
                            if s.caller_is_admin {
                                theme::status_pill(ui, "Admin", PRIMARY_SKY);
                            }
                        }
                    });
                    ui.label(
                        RichText::new(hero_subtitle)
                            .size(12.5)
                            .color(TEXT_SECONDARY),
                    );
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .add_enabled(online, theme::primary_button("Analyse rapide"))
                            .clicked()
                        {
                            state.active_tab = Tab::Scanner;
                            state.push_action(UiAction::StartScan {
                                scan_type: ScanType::Quick,
                                targets: Vec::new(),
                            });
                        }
                        if ui
                            .add_enabled(online, theme::secondary_button("Analyse complète"))
                            .clicked()
                        {
                            state.active_tab = Tab::Scanner;
                            state.push_action(UiAction::StartScan {
                                scan_type: ScanType::Full,
                                targets: Vec::new(),
                            });
                        }
                        if active_threats > 0 {
                            if ui.add(theme::danger_button("Voir les menaces")).clicked() {
                                state.active_tab = Tab::Scanner;
                            }
                        }
                        if is_paused || (online && (!realtime_on || !behavior_on || !web_on)) {
                            if ui.add(theme::success_button("Réactiver")).clicked() {
                                state.push_action(UiAction::ResumeProtection);
                            }
                        }
                    });
                });
            });
        });

    // 1b. Update available banner (if automatic GitHub Releases check found a newer version)
    if let Some(upd) = state.app_update_info.clone() {
        if upd.update_available {
            ui.add_space(10.0);
            Frame::new()
                .fill(BG_CARD)
                .stroke(Stroke::new(
                    1.0_f32,
                    Color32::from_rgba_unmultiplied(
                        PRIMARY_SKY.r(),
                        PRIMARY_SKY.g(),
                        PRIMARY_SKY.b(),
                        95,
                    ),
                ))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::symmetric(16, 12))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        theme::status_pill(ui, &format!("v{}", upd.latest_version), PRIMARY_SKY);
                        ui.label(
                            RichText::new("Nouvelle version disponible (vérifiée par SHA-256 via GitHub Releases)")
                                .size(12.5)
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if let Some(path) = &upd.downloaded_installer_path {
                                if ui.add(theme::primary_button("Installer maintenant")).clicked() {
                                    state.push_action(UiAction::LaunchDownloadedInstaller(path.clone()));
                                }
                            } else if ui
                                .add_enabled(
                                    online && !state.app_update_busy,
                                    theme::primary_button("Télécharger (SHA-256)"),
                                )
                                .clicked()
                            {
                                state.push_action(UiAction::DownloadAppUpdate);
                            }
                        });
                    });
                });
        }
    }

    ui.add_space(12.0);

    // 2. 3-Column Module Cards (Temps réel, Comportement & Rançongiciel, Assistant IA facultatif)
    let paused_modules = status
        .as_ref()
        .map(|s| s.paused_modules.clone())
        .unwrap_or_default();

    ui.columns(3, |cols| {
        module_card(
            &mut cols[0],
            "Temps réel",
            "Analyse immédiate des fichiers créés ou téléchargés.",
            realtime_on,
            paused_modules.contains(&ProtectionModule::Realtime),
            SUCCESS_GREEN,
            online,
            None,
            |new_val| {
                state.push_action(UiAction::ToggleModule {
                    module: ProtectionModule::Realtime,
                    enabled: new_val,
                });
            },
        );

        module_card(
            &mut cols[1],
            "Comportement",
            "Surveille chiffrements massifs, persistance et scripts.",
            behavior_on,
            paused_modules.contains(&ProtectionModule::Behavior),
            SUCCESS_GREEN,
            online,
            None,
            |new_val| {
                state.push_action(UiAction::ToggleModule {
                    module: ProtectionModule::Behavior,
                    enabled: new_val,
                });
            },
        );

        module_card(
            &mut cols[2],
            "Assistant IA",
            "Explique les alertes en mots simples (local ou API).",
            ai_on,
            false,
            PRIMARY_SKY,
            online,
            Some(if ai_on { "Activé" } else { "Optionnel" }),
            |new_val| {
                state.push_action(UiAction::ToggleModule {
                    module: ProtectionModule::Ai,
                    enabled: new_val,
                });
            },
        );
    });

    ui.add_space(12.0);

    // 3. Compact 4-Column Metrics Row
    let yara_val = status
        .as_ref()
        .map(|s| s.signature_db.yara_rules_count.to_string())
        .unwrap_or_else(|| "--".to_string());
    let sha_val = status
        .as_ref()
        .map(|s| s.signature_db.hash_signatures_count.to_string())
        .unwrap_or_else(|| "--".to_string());
    let sig_ver = status
        .as_ref()
        .map(|s| format!("Base v{}", s.signature_db.version))
        .unwrap_or_else(|| "Hors ligne".to_string());
    let q_count = status
        .as_ref()
        .map(|s| s.quarantine_count)
        .unwrap_or(state.quarantine.len());
    let b_count = status
        .as_ref()
        .map(|s| s.behavior_alert_count)
        .unwrap_or(state.behavior_alerts.len());

    let (last_scan_val, last_scan_sub, last_scan_col) = match state.scan_progress.status {
        ScanStatus::Running => (
            "En cours".to_string(),
            format!("{} fichier(s)", state.scan_progress.files_scanned),
            PRIMARY_SKY,
        ),
        ScanStatus::Paused => (
            "En pause".to_string(),
            format!("{} fichier(s)", state.scan_progress.files_scanned),
            WARNING_AMBER,
        ),
        ScanStatus::Completed => (
            "Terminé".to_string(),
            format!("{} analysé(s)", state.scan_progress.files_scanned),
            SUCCESS_GREEN,
        ),
        ScanStatus::Cancelled => (
            "Annulé".to_string(),
            format!("{} analysé(s)", state.scan_progress.files_scanned),
            WARNING_AMBER,
        ),
        ScanStatus::Error => ("Erreur".to_string(), "Voir Analyses".to_string(), DANGER_RED),
        ScanStatus::Idle => ("Prêt".to_string(), "Aucun scan récent".to_string(), TEXT_PRIMARY),
    };

    ui.columns(4, |cols| {
        theme::kpi_box(&mut cols[0], "Règles YARA-X", &yara_val, &sig_ver, SUCCESS_GREEN);
        theme::kpi_box(
            &mut cols[1],
            "Signatures SHA-256",
            &sha_val,
            "Base locale",
            PRIMARY_SKY,
        );
        theme::kpi_box(
            &mut cols[2],
            "Quarantaine",
            &q_count.to_string(),
            &format!("{} alerte(s)", b_count),
            if q_count > 0 { WARNING_AMBER } else { TEXT_PRIMARY },
        );
        theme::kpi_box(
            &mut cols[3],
            "Dernier scan",
            &last_scan_val,
            &last_scan_sub,
            last_scan_col,
        );
    });

    ui.add_space(12.0);

    // 4. Compact Quick Controls Strip (Bouclier Web local + Mode Jeu + Pause rapide)
    theme::section_card(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 12.0;

            // Bouclier réseau/web local
            ui.horizontal(|ui| {
                let web_active = web_on && !paused_modules.contains(&ProtectionModule::WebLocal);
                let mut web_val = web_active;
                ui.add_enabled_ui(online, |ui| {
                    if theme::modern_toggle(ui, &mut web_val).clicked() {
                        state.push_action(UiAction::ToggleModule {
                            module: ProtectionModule::WebLocal,
                            enabled: web_val,
                        });
                    }
                });
                ui.label(
                    RichText::new("Bouclier Web local")
                        .size(12.5)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
            });

            ui.separator();

            // Mode Jeu discret
            ui.horizontal(|ui| {
                let resp = theme::toggle_switch(ui, game_mode, PRIMARY_SKY, online);
                if resp.clicked() {
                    state.push_action(UiAction::SetGameMode(!game_mode));
                }
                ui.label(
                    RichText::new("Mode Jeu")
                        .size(12.5)
                        .strong()
                        .color(if game_mode { PRIMARY_SKY } else { TEXT_PRIMARY }),
                )
                .on_hover_text("Silence les notifications non critiques pendant vos jeux.");
            });

            ui.separator();

            // Pause rapide
            ui.label(RichText::new("Pause :").size(12.0).color(TEXT_SECONDARY));
            let all_core = vec![
                ProtectionModule::Realtime,
                ProtectionModule::Behavior,
                ProtectionModule::WebLocal,
            ];
            for (dur, short_lbl) in [
                (PauseDuration::Minutes15, "15 min"),
                (PauseDuration::Hour1, "1 h"),
                (PauseDuration::UntilReboot, "Redémarrage"),
            ] {
                if ui
                    .add_enabled(online, theme::secondary_button(short_lbl))
                    .on_hover_text("Pause temporaire des boucliers principaux (UAC)")
                    .clicked()
                {
                    state.push_action(UiAction::PauseProtection {
                        duration: dur,
                        modules: all_core.clone(),
                    });
                }
            }
        });
    });

    ui.add_space(12.0);

    // 5. Cohabitation Windows Defender & Limites honnêtes (compact collapsible card)
    theme::section_card(ui, |ui| {
        egui::CollapsingHeader::new(
            RichText::new("Cohabitation Windows Defender & Limites honnêtes")
                .size(13.5)
                .strong()
                .color(TEXT_PRIMARY),
        )
        .id_salt("defender_cohabitation_header")
        .default_open(false)
        .show(ui, |ui| {
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "• Windows 10/11 exige un pilote noyau PPL signé par le programme Microsoft Virus Initiative (MVI) pour désactiver automatiquement Windows Defender.",
                )
                .size(12.0)
                .color(TEXT_SECONDARY),
            );
            ui.label(
                RichText::new(
                    "• Sans ce pilote noyau propriétaire, Tanox CyberShield fonctionne en mode complémentaire sûr aux côtés de Windows Defender ou ESET, sans conflit système.",
                )
                .size(12.0)
                .color(TEXT_SECONDARY),
            );
            ui.label(
                RichText::new(
                    "• Vous pouvez consulter ou ajuster directement la protection Windows dans l'application Sécurité Windows si vous le souhaitez.",
                )
                .size(12.0)
                .color(TEXT_SECONDARY),
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui
                    .add(theme::secondary_button("Ouvrir Sécurité Windows"))
                    .clicked()
                {
                    if let Err(err) = open_windows_security() {
                        state.push_action(UiAction::ShowToast {
                            title: "Sécurité Windows".to_string(),
                            message: err,
                            level: ToastLevel::Warning,
                            critical: false,
                        });
                    }
                }
                if let Some(s) = &status {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!(
                                "Service : {:.1} % CPU • {:.1} Mo RAM",
                                s.cpu_percent, s.memory_mb
                            ))
                            .size(11.5)
                            .color(TEXT_MUTED),
                        );
                    });
                }
            });
        });
    });
}

#[allow(clippy::too_many_arguments)]
fn module_card(
    ui: &mut Ui,
    title: &str,
    description: &str,
    is_on: bool,
    is_paused: bool,
    active_color: Color32,
    online: bool,
    custom_badge: Option<&str>,
    mut on_toggle: impl FnMut(bool),
) {
    let border = if is_paused {
        Color32::from_rgba_unmultiplied(WARNING_AMBER.r(), WARNING_AMBER.g(), WARNING_AMBER.b(), 110)
    } else {
        BORDER_SUBTLE
    };

    Frame::new()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.set_min_height(106.0);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 6.0;
                ui.horizontal(|ui| {
                    ui.label(RichText::new(title).size(13.5).strong().color(TEXT_PRIMARY));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let effective = is_on && !is_paused;
                        let resp = theme::toggle_switch(ui, effective, active_color, online);
                        if resp.clicked() {
                            on_toggle(!effective);
                        }
                    });
                });

                if is_paused {
                    theme::status_pill(ui, "En pause", WARNING_AMBER);
                } else if let Some(b) = custom_badge {
                    theme::status_pill(ui, b, if is_on { active_color } else { TEXT_SECONDARY });
                } else if is_on {
                    theme::status_pill(ui, "Actif", active_color);
                } else {
                    theme::status_pill(ui, "Désactivé", DANGER_RED);
                }

                ui.label(RichText::new(description).size(11.5).color(TEXT_SECONDARY));
            });
        });
}

fn open_windows_security() -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        std::process::Command::new("cmd")
            .args(["/C", "start", "windowsdefender:"])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("Impossible d'ouvrir Sécurité Windows : {}", e))
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err("Sécurité Windows est uniquement disponible sur Windows.".to_string())
    }
}
