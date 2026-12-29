use crate::state::{AppState, UiAction};
use crate::theme::{
    self, ACCENT_CYAN, BG_CARD_ALT, BORDER_SUBTLE, DANGER_RED, SUCCESS_GREEN, TEXT_PRIMARY,
    TEXT_SECONDARY, WARNING_AMBER,
};
use cybershield_common::models::BehaviorCategory;
use egui::{CornerRadius, Frame, Margin, RichText, Stroke, Ui};

const ALL_CATEGORIES: [BehaviorCategory; 6] = [
    BehaviorCategory::RansomwareMassModify,
    BehaviorCategory::StartupPersistence,
    BehaviorCategory::HiddenPowerShell,
    BehaviorCategory::ScheduledTaskCreated,
    BehaviorCategory::NewProcessSuspicious,
    BehaviorCategory::UsbDeviceConnected,
];

pub fn show(ui: &mut Ui, state: &mut AppState) {
    theme::section_header(
        ui,
        "Temps réel & Détection comportementale",
        "Surveillance continue des dossiers sensibles, périphériques USB, persistance au démarrage et scripts suspects",
    );

    let online = state.service_online;
    let realtime_on = state
        .status
        .as_ref()
        .map(|s| s.realtime_active)
        .unwrap_or(false);
    let behavior_on = state
        .status
        .as_ref()
        .map(|s| s.behavior_active)
        .unwrap_or(false);

    // 1. Watched folders & surfaces card
    theme::card_frame().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("Zones & comportements surveillés")
                    .size(15.5)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(6.0);
            theme::status_badge(
                ui,
                if realtime_on {
                    "Temps réel : Actif"
                } else {
                    "Temps réel : Inactif"
                },
                if realtime_on { SUCCESS_GREEN } else { DANGER_RED },
            );
            theme::status_badge(
                ui,
                if behavior_on {
                    "Comportements : Actif"
                } else {
                    "Comportements : Inactif"
                },
                if behavior_on { SUCCESS_GREEN } else { DANGER_RED },
            );
        });

        ui.add_space(6.0);
        ui.label(
            RichText::new("Surveillance active sur : Téléchargements, Bureau, Temp, dossiers Démarrage, clés USB amovibles, Registre Run/RunOnce, tâches planifiées et nouveaux processus suspects.")
                .size(12.5)
                .color(TEXT_SECONDARY),
        );

        let watched = state
            .status
            .as_ref()
            .map(|s| s.watched_paths.clone())
            .unwrap_or_default();

        if !watched.is_empty() {
            ui.add_space(6.0);
            ui.label(
                RichText::new("Dossiers surveillés par le service :")
                    .size(12.5)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.horizontal_wrapped(|ui| {
                for p in &watched {
                    Frame::new()
                        .fill(BG_CARD_ALT)
                        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(8, 4))
                        .show(ui, |ui| {
                            ui.label(RichText::new(p).size(11.5).monospace().color(ACCENT_CYAN));
                        });
                }
            });
        }
    });

    ui.add_space(10.0);

    // 2. Category filter bar
    theme::card_frame().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!(
                    "Fil des alertes comportementales ({})",
                    state.behavior_alerts.len()
                ))
                .size(15.0)
                .strong()
                .color(TEXT_PRIMARY),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(online, theme::secondary_button("Actualiser le fil"))
                    .clicked()
                {
                    state.push_action(UiAction::RefreshBehaviorAlerts);
                }
            });
        });

        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            if ui
                .selectable_label(state.behavior_filter_category.is_none(), "Toutes")
                .clicked()
            {
                state.behavior_filter_category = None;
            }
            for cat in ALL_CATEGORIES {
                let selected = state.behavior_filter_category == Some(cat);
                if ui.selectable_label(selected, cat.label_fr()).clicked() {
                    state.behavior_filter_category = Some(cat);
                }
            }
        });
    });

    ui.add_space(10.0);

    let alerts: Vec<_> = state
        .behavior_alerts
        .iter()
        .filter(|a| {
            state
                .behavior_filter_category
                .map(|c| a.category == c)
                .unwrap_or(true)
        })
        .cloned()
        .collect();

    if alerts.is_empty() {
        theme::card_frame().show(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(14.0);
                theme::status_badge(ui, "Activité normale", SUCCESS_GREEN);
                ui.add_space(6.0);
                ui.label(
                    RichText::new(
                        "Aucune alerte comportementale enregistrée pour ce filtre.",
                    )
                    .size(13.0)
                    .color(TEXT_SECONDARY),
                );
                ui.add_space(14.0);
            });
        });
        return;
    }

    for alert in alerts {
        Frame::new()
            .fill(BG_CARD_ALT)
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::same(12))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    theme::severity_badge(ui, alert.severity);
                    theme::status_badge(ui, alert.category.label_fr(), WARNING_AMBER);
                    ui.label(
                        RichText::new(&alert.title)
                            .size(14.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new(theme::format_datetime_local(alert.timestamp))
                                .size(11.5)
                                .color(TEXT_SECONDARY),
                        );
                    });
                });
                ui.add_space(4.0);
                ui.label(
                    RichText::new(&alert.description)
                        .size(12.5)
                        .color(TEXT_SECONDARY),
                );
                if alert.process_name.is_some() || alert.pid.is_some() || alert.target_path.is_some() {
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        if let Some(proc_name) = &alert.process_name {
                            ui.label(
                                RichText::new(format!("Processus : {}", proc_name))
                                    .size(11.5)
                                    .monospace()
                                    .color(ACCENT_CYAN),
                            );
                        }
                        if let Some(pid) = alert.pid {
                            ui.label(
                                RichText::new(format!("PID : {}", pid))
                                    .size(11.5)
                                    .monospace()
                                    .color(TEXT_SECONDARY),
                            );
                        }
                        if let Some(target) = &alert.target_path {
                            ui.label(
                                RichText::new(format!("Cible : {}", target))
                                    .size(11.5)
                                    .monospace()
                                    .color(TEXT_SECONDARY),
                            );
                        }
                    });
                }
            });
        ui.add_space(6.0);
    }
}
