use crate::state::{AppState, Tab, UiAction};
use crate::theme::{
    self, ACCENT_CYAN, BG_CARD_ALT, BORDER_SUBTLE, DANGER_RED, SUCCESS_GREEN, TEXT_PRIMARY,
    TEXT_SECONDARY, WARNING_AMBER,
};
use cybershield_common::models::{PauseDuration, ProtectionModule};
use cybershield_common::HONEST_LIMITATIONS_FR;
use egui::{Color32, CornerRadius, Frame, Margin, RichText, Stroke, Ui};

pub fn show(ui: &mut Ui, state: &mut AppState) {
    theme::section_header(
        ui,
        "Tableau de bord de protection",
        "Vue d'ensemble en temps réel des boucliers, ressources et réglages de protection",
    );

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

    // 1. Hero status card
    let (hero_title, hero_desc, hero_color, emblem_text) = if !online {
        (
            "Service moteur hors ligne",
            "L'interface ne parvient pas à joindre le service Windows TanoxCyberShieldSvc. Démarrez le service pour activer les protections.",
            DANGER_RED,
            "!",
        )
    } else if is_paused {
        (
            "Protection en pause",
            "Un ou plusieurs boucliers sont temporairement suspendus. Réactivez la protection dès que possible.",
            WARNING_AMBER,
            "II",
        )
    } else if realtime_on && behavior_on && web_on {
        (
            "Votre appareil est protégé",
            "Tous les boucliers locaux (temps réel, comportements et réseau/web local) sont actifs. Fonctionnement 100 % hors ligne.",
            SUCCESS_GREEN,
            "OK",
        )
    } else if realtime_on || behavior_on || web_on {
        (
            "Protection partielle",
            "Au moins un bouclier principal est désactivé. Vérifiez les interrupteurs ci-dessous.",
            WARNING_AMBER,
            "!",
        )
    } else {
        (
            "Protection désactivée",
            "Tous les boucliers principaux sont arrêtés. Cliquez sur les interrupteurs ou sur Réactiver pour reprendre la surveillance.",
            DANGER_RED,
            "X",
        )
    };

    theme::card_frame().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            theme::draw_shield_emblem(ui, 64.0, hero_color, emblem_text);
            ui.add_space(10.0);
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(hero_title).size(20.0).strong().color(hero_color));
                    ui.add_space(6.0);
                    if let Some(s) = &status {
                        if s.caller_is_admin {
                            theme::status_badge(ui, "Session Admin", ACCENT_CYAN);
                        } else {
                            theme::status_badge(ui, "Session standard (UAC à la demande)", TEXT_SECONDARY);
                        }
                    }
                });
                ui.add_space(2.0);
                ui.label(RichText::new(hero_desc).size(13.0).color(TEXT_SECONDARY));
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    if ui.add(theme::primary_button("Lancer une analyse rapide")).clicked() {
                        state.active_tab = Tab::Scanner;
                        state.push_action(UiAction::StartScan {
                            scan_type: cybershield_common::models::ScanType::Quick,
                            targets: Vec::new(),
                        });
                    }
                    if is_paused || (online && (!realtime_on || !behavior_on || !web_on)) {
                        if ui.add(theme::success_button("Réactiver tous les boucliers")).clicked() {
                            state.push_action(UiAction::ResumeProtection);
                        }
                    }
                    if ui.add(theme::secondary_button("Actualiser l'état")).clicked() {
                        state.push_action(UiAction::RefreshAll);
                    }
                });
            });
        });
    });

    ui.add_space(10.0);

    // 2. KPI Metrics row
    let cpu_str = status
        .as_ref()
        .map(|s| format!("{:.1} %", s.cpu_percent))
        .unwrap_or_else(|| "--".to_string());
    let ram_str = status
        .as_ref()
        .map(|s| format!("{:.1} Mo", s.memory_mb))
        .unwrap_or_else(|| "--".to_string());
    let sig_val = status
        .as_ref()
        .map(|s| format!("{} YARA", s.signature_db.yara_rules_count))
        .unwrap_or_else(|| "--".to_string());
    let sig_sub = status
        .as_ref()
        .map(|s| {
            format!(
                "{} empreintes SHA-256 • v{}",
                s.signature_db.hash_signatures_count, s.signature_db.version
            )
        })
        .unwrap_or_else(|| "Service hors ligne".to_string());
    let q_count = status
        .as_ref()
        .map(|s| s.quarantine_count)
        .unwrap_or(state.quarantine.len());
    let b_count = status
        .as_ref()
        .map(|s| s.behavior_alert_count)
        .unwrap_or(state.behavior_alerts.len());

    ui.horizontal_wrapped(|ui| {
        theme::kpi_box(ui, "Processeur (Service)", &cpu_str, "Impact faible en arrière-plan", ACCENT_CYAN);
        theme::kpi_box(ui, "Mémoire vive (RAM)", &ram_str, "Moteur natif Rust", ACCENT_CYAN);
        theme::kpi_box(ui, "Base de signatures", &sig_val, &sig_sub, SUCCESS_GREEN);
        theme::kpi_box(
            ui,
            "Quarantaine chiffrée",
            &format!("{} fichier(s)", q_count),
            &format!("{} alerte(s) comportementale(s)", b_count),
            if q_count > 0 { WARNING_AMBER } else { TEXT_PRIMARY },
        );
    });

    ui.add_space(12.0);

    // 3. Four separate protection switches
    ui.label(
        RichText::new("Boucliers & modules indépendants")
            .size(16.0)
            .strong()
            .color(TEXT_PRIMARY),
    );
    ui.label(
        RichText::new("Chaque protection se contrôle séparément. Désactiver un bouclier principal demande une confirmation administrateur (UAC).")
            .size(12.5)
            .color(TEXT_SECONDARY),
    );
    ui.add_space(6.0);

    let paused_modules = status
        .as_ref()
        .map(|s| s.paused_modules.clone())
        .unwrap_or_default();

    egui::Grid::new("dashboard_modules_grid")
        .num_columns(2)
        .spacing([12.0, 12.0])
        .min_col_width((ui.available_width() * 0.46).max(260.0))
        .show(ui, |ui| {
            module_switch_card(
                ui,
                "1. Protection en temps réel",
                "Analyse rapide dès la création ou modification de fichiers dans Téléchargements, Bureau, Temp et clés USB.",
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

            module_switch_card(
                ui,
                "2. Détection comportementale",
                "Surveille les modifications massives (rançongiciel), ajouts au démarrage, PowerShell caché et tâches planifiées.",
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
            ui.end_row();

            module_switch_card(
                ui,
                "3. Bouclier réseau / web local",
                "Vérifie localement les téléchargements et indicateurs suspects sans proxy invasif ni envoi de données en ligne.",
                web_on,
                paused_modules.contains(&ProtectionModule::WebLocal),
                SUCCESS_GREEN,
                online,
                None,
                |new_val| {
                    state.push_action(UiAction::ToggleModule {
                        module: ProtectionModule::WebLocal,
                        enabled: new_val,
                    });
                },
            );

            module_switch_card(
                ui,
                "4. Assistant IA (facultatif)",
                "Désactivé par défaut. Explique les alertes en mots simples via Ollama, LM Studio ou une API choisie. N'altère jamais le verdict du moteur.",
                ai_on,
                false,
                ACCENT_CYAN,
                online,
                Some(if ai_on { "Activé (facultatif)" } else { "Désactivé par défaut" }),
                |new_val| {
                    state.push_action(UiAction::ToggleModule {
                        module: ProtectionModule::Ai,
                        enabled: new_val,
                    });
                },
            );
            ui.end_row();
        });

    ui.add_space(12.0);

    // 4. Pause rapide + Mode Jeu discret (side-by-side)
    egui::Grid::new("dashboard_pause_gamemode_grid")
        .num_columns(2)
        .spacing([12.0, 12.0])
        .min_col_width((ui.available_width() * 0.46).max(260.0))
        .show(ui, |ui| {
            // Pause rapide card
            theme::card_frame().show(ui, |ui| {
                ui.set_min_height(118.0);
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("Mise en pause temporaire")
                                .size(15.0)
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        theme::status_badge(ui, "Confirmation UAC requise", WARNING_AMBER);
                    });
                    ui.label(
                        RichText::new("Suspend temporairement les 3 boucliers principaux (Temps réel, Comportements, Réseau local). Un bandeau d'alerte reste affiché tant que la pause est active.")
                            .size(12.0)
                            .color(TEXT_SECONDARY),
                    );
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        let all_core = vec![
                            ProtectionModule::Realtime,
                            ProtectionModule::Behavior,
                            ProtectionModule::WebLocal,
                        ];
                        for dur in [
                            PauseDuration::Minutes15,
                            PauseDuration::Hour1,
                            PauseDuration::UntilReboot,
                        ] {
                            let btn = ui.add_enabled(
                                online,
                                theme::secondary_button(&format!("Pause {}", dur.label_fr())),
                            );
                            if btn.clicked() {
                                state.push_action(UiAction::PauseProtection {
                                    duration: dur,
                                    modules: all_core.clone(),
                                });
                            }
                        }
                        if is_paused {
                            if ui.add_enabled(online, theme::success_button("Reprendre maintenant")).clicked() {
                                state.push_action(UiAction::ResumeProtection);
                            }
                        }
                    });
                });
            });

            // Mode Jeu discret card
            theme::card_frame().show(ui, |ui| {
                ui.set_min_height(118.0);
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("Mode Jeu discret")
                                .size(15.0)
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let resp = theme::toggle_switch(ui, game_mode, ACCENT_CYAN, online);
                            if resp.clicked() {
                                state.push_action(UiAction::SetGameMode(!game_mode));
                            }
                            ui.label(
                                RichText::new(if game_mode { "Actif" } else { "Inactif" })
                                    .size(12.5)
                                    .strong()
                                    .color(if game_mode { ACCENT_CYAN } else { TEXT_SECONDARY }),
                            );
                        });
                    });
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("Rend silencieuses les notifications non critiques et évite les ralentissements en plein écran pendant vos jeux ou présentations. Les alertes critiques de sécurité restent actives.")
                            .size(12.5)
                            .color(TEXT_SECONDARY),
                    );
                });
            });
            ui.end_row();
        });

    ui.add_space(12.0);

    // 5. Honest technical limitations disclosure box
    let limitations_text = status
        .as_ref()
        .map(|s| s.limitations_notice.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(HONEST_LIMITATIONS_FR);

    theme::tinted_card_frame(
        Color32::from_rgb(0x11, 0x1D, 0x33),
        Color32::from_rgb(0x2D, 0x45, 0x6B),
    )
    .show(ui, |ui| {
        ui.vertical(|ui| {
            ui.horizontal(|ui| {
                theme::status_badge(ui, "Transparence technique", ACCENT_CYAN);
                ui.label(
                    RichText::new("Limites connues & cohabitation avec Defender / ESET")
                        .size(14.5)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new(limitations_text)
                    .size(12.5)
                    .color(TEXT_SECONDARY),
            );
        });
    });
}

#[allow(clippy::too_many_arguments)]
fn module_switch_card(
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
        WARNING_AMBER
    } else if is_on {
        BORDER_SUBTLE
    } else {
        Color32::from_rgb(0x3A, 0x2B, 0x33)
    };

    Frame::new()
        .fill(BG_CARD_ALT)
        .stroke(Stroke::new(1.0_f32, border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.set_min_height(98.0);
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(title).size(14.5).strong().color(TEXT_PRIMARY));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let resp = theme::toggle_switch(ui, is_on && !is_paused, active_color, online);
                        if resp.clicked() {
                            on_toggle(!(is_on && !is_paused));
                        }
                    });
                });
                ui.add_space(4.0);
                if is_paused {
                    theme::status_badge(ui, "En pause", WARNING_AMBER);
                } else if let Some(b) = custom_badge {
                    theme::status_badge(ui, b, if is_on { active_color } else { TEXT_SECONDARY });
                } else if is_on {
                    theme::status_badge(ui, "Actif", active_color);
                } else {
                    theme::status_badge(ui, "Désactivé", DANGER_RED);
                }
                ui.add_space(4.0);
                ui.label(RichText::new(description).size(12.0).color(TEXT_SECONDARY));
            });
        });
}
