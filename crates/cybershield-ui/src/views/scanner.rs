use crate::state::{AppState, Tab, UiAction};
use crate::theme::{
    self, ACCENT_CYAN, BG_CARD_ALT, BORDER_SUBTLE, DANGER_RED, SUCCESS_GREEN, TEXT_PRIMARY,
    TEXT_SECONDARY, WARNING_AMBER,
};
use cybershield_common::config::{ScanSchedule, ScheduleFrequency};
use cybershield_common::models::{ScanStatus, ScanType};
use egui::{CornerRadius, Frame, Margin, RichText, Stroke, Ui};

pub fn show(ui: &mut Ui, state: &mut AppState) {
    theme::section_header(
        ui,
        "Analyses & Planification",
        "Lancez une analyse à la demande, contrôlez la progression en direct et programmez vos vérifications périodiques",
    );

    let online = state.service_online;
    let progress = state.scan_progress.clone();
    let is_running = progress.status == ScanStatus::Running;
    let is_paused = progress.status == ScanStatus::Paused;
    let is_active = is_running || is_paused;

    // 1. Scan launch actions card
    theme::card_frame().show(ui, |ui| {
        ui.label(
            RichText::new("Lancer une analyse")
                .size(15.5)
                .strong()
                .color(TEXT_PRIMARY),
        );
        ui.label(
            RichText::new("Les fichiers suspects détectés ne sont jamais supprimés automatiquement : vous choisissez de les isoler en quarantaine chiffrée.")
                .size(12.5)
                .color(TEXT_SECONDARY),
        );
        ui.add_space(8.0);

        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(online && !is_active, theme::primary_button("Analyse rapide"))
                .on_hover_text("Analyse les zones critiques (Téléchargements, Bureau, Temp, Démarrage)")
                .clicked()
            {
                state.push_action(UiAction::StartScan {
                    scan_type: ScanType::Quick,
                    targets: Vec::new(),
                });
            }

            if ui
                .add_enabled(online && !is_active, theme::secondary_button("Analyse complète"))
                .on_hover_text("Analyse approfondie des disques locaux")
                .clicked()
            {
                state.push_action(UiAction::StartScan {
                    scan_type: ScanType::Full,
                    targets: Vec::new(),
                });
            }

            if ui
                .add_enabled(
                    online && !is_active,
                    theme::secondary_button("Analyse personnalisée (dossier)..."),
                )
                .clicked()
            {
                if let Some(folder) = rfd::FileDialog::new()
                    .set_title("Choisir un dossier à analyser — Tanox CyberShield")
                    .pick_folder()
                {
                    state.push_action(UiAction::StartScan {
                        scan_type: ScanType::Custom,
                        targets: vec![folder.to_string_lossy().to_string()],
                    });
                }
            }

            if ui
                .add_enabled(
                    online && !is_active,
                    theme::secondary_button("Analyser un fichier..."),
                )
                .clicked()
            {
                if let Some(file) = rfd::FileDialog::new()
                    .set_title("Choisir un fichier à analyser — Tanox CyberShield")
                    .pick_file()
                {
                    state.push_action(UiAction::StartScan {
                        scan_type: ScanType::SingleFile,
                        targets: vec![file.to_string_lossy().to_string()],
                    });
                }
            }

            if ui
                .add_enabled(online && !is_active, theme::secondary_button("Analyse clé USB"))
                .on_hover_text("Analyse les supports amovibles connectés")
                .clicked()
            {
                state.push_action(UiAction::StartScan {
                    scan_type: ScanType::Usb,
                    targets: Vec::new(),
                });
            }
        });
    });

    ui.add_space(10.0);

    // 2. Live scan status & controls card
    theme::card_frame().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            let scan_label = progress
                .scan_type
                .map(|t| t.label_fr())
                .unwrap_or("Aucune analyse en cours");
            ui.label(RichText::new(scan_label).size(15.5).strong().color(TEXT_PRIMARY));
            ui.add_space(6.0);
            let (st_text, st_col) = match progress.status {
                ScanStatus::Idle => ("En attente", TEXT_SECONDARY),
                ScanStatus::Running => ("En cours", ACCENT_CYAN),
                ScanStatus::Paused => ("En pause", WARNING_AMBER),
                ScanStatus::Completed => ("Terminée", SUCCESS_GREEN),
                ScanStatus::Cancelled => ("Arrêtée", WARNING_AMBER),
                ScanStatus::Error => ("Erreur", DANGER_RED),
            };
            theme::status_badge(ui, st_text, st_col);

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(online && is_active, theme::danger_button("Arrêter"))
                    .clicked()
                {
                    state.push_action(UiAction::StopScan);
                }
                if is_paused {
                    if ui
                        .add_enabled(online, theme::success_button("Reprendre"))
                        .clicked()
                    {
                        state.push_action(UiAction::ResumeScan);
                    }
                } else {
                    if ui
                        .add_enabled(online && is_running, theme::warning_button("Pause"))
                        .clicked()
                    {
                        state.push_action(UiAction::PauseScan);
                    }
                }
            });
        });

        ui.add_space(8.0);

        // Progress bar
        let fraction = match progress.status {
            ScanStatus::Running => {
                if progress.total_estimated > 0 {
                    Some((progress.files_scanned as f32 / progress.total_estimated as f32).min(0.99))
                } else {
                    None
                }
            }
            ScanStatus::Paused => {
                if progress.total_estimated > 0 {
                    Some((progress.files_scanned as f32 / progress.total_estimated as f32).min(0.99))
                } else {
                    Some(0.5)
                }
            }
            ScanStatus::Completed => Some(1.0),
            _ => Some(0.0),
        };
        let bar_color = match progress.status {
            ScanStatus::Paused => WARNING_AMBER,
            ScanStatus::Error => DANGER_RED,
            ScanStatus::Completed => SUCCESS_GREEN,
            _ => ACCENT_CYAN,
        };
        theme::progress_bar_rect(ui, fraction, bar_color);

        ui.add_space(8.0);

        ui.horizontal_wrapped(|ui| {
            metric_pill(ui, "Fichiers analysés", &progress.files_scanned.to_string(), ACCENT_CYAN);
            metric_pill(ui, "Ignorés", &progress.files_skipped.to_string(), TEXT_SECONDARY);
            metric_pill(
                ui,
                "Volume analysé",
                &theme::format_bytes(progress.bytes_scanned),
                TEXT_PRIMARY,
            );
            metric_pill(
                ui,
                "Menaces détectées",
                &progress.threats.len().to_string(),
                if progress.threats.is_empty() {
                    SUCCESS_GREEN
                } else {
                    DANGER_RED
                },
            );
        });

        if !progress.current_file.is_empty() {
            ui.add_space(6.0);
            let shown = theme::truncate_middle(&progress.current_file, 100);
            ui.label(
                RichText::new(format!("Fichier en cours : {}", shown))
                    .size(12.0)
                    .monospace()
                    .color(TEXT_SECONDARY),
            )
            .on_hover_text(&progress.current_file);
        }

        if let Some(err) = &progress.error_message {
            ui.add_space(6.0);
            ui.label(RichText::new(format!("Erreur d'analyse : {}", err)).color(DANGER_RED));
        }
    });

    ui.add_space(10.0);

    // 3. Detected threats table
    let ai_enabled = state.is_ai_enabled();
    theme::card_frame().show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!(
                    "Menaces détectées ({})",
                    progress.threats.len()
                ))
                .size(15.5)
                .strong()
                .color(TEXT_PRIMARY),
            );
            if !ai_enabled {
                ui.add_space(8.0);
                ui.label(
                    RichText::new("Astuce : activez l'Assistant IA (facultatif) pour obtenir une explication simplifiée.")
                        .size(11.5)
                        .color(TEXT_SECONDARY),
                );
            }
        });

        ui.add_space(6.0);

        if progress.threats.is_empty() {
            ui.label(
                RichText::new("Aucune menace détectée lors de cette analyse.")
                    .size(13.0)
                    .color(TEXT_SECONDARY),
            );
        } else {
            for threat in &progress.threats {
                Frame::new()
                    .fill(BG_CARD_ALT)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::same(12))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            theme::severity_badge(ui, threat.severity);
                            ui.label(
                                RichText::new(&threat.threat_name)
                                    .size(14.0)
                                    .strong()
                                    .color(TEXT_PRIMARY),
                            );
                            theme::status_badge(ui, &threat.engine, ACCENT_CYAN);
                            if threat.quarantined {
                                theme::status_badge(ui, "Isolé en quarantaine", SUCCESS_GREEN);
                            }
                        });
                        ui.add_space(3.0);
                        ui.label(
                            RichText::new(&threat.file_path)
                                .size(12.0)
                                .monospace()
                                .color(TEXT_SECONDARY),
                        );
                        ui.label(
                            RichText::new(format!(
                                "Raison : {} • Taille : {} • SHA-256 : {}...",
                                threat.reason,
                                theme::format_bytes(threat.file_size),
                                &threat.sha256.chars().take(16).collect::<String>()
                            ))
                            .size(12.0)
                            .color(TEXT_SECONDARY),
                        );
                        if !threat.matched_rules.is_empty() {
                            ui.label(
                                RichText::new(format!(
                                    "Règles : {}",
                                    threat.matched_rules.join(", ")
                                ))
                                .size(11.5)
                                .color(TEXT_SECONDARY),
                            );
                        }
                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            if threat.quarantined {
                                ui.add_enabled(false, theme::secondary_button("Déjà en quarantaine"));
                            } else if ui
                                .add_enabled(online, theme::warning_button("Mettre en quarantaine"))
                                .clicked()
                            {
                                state.push_action(UiAction::QuarantineThreat(threat.clone()));
                            }

                            let ai_btn = ui.add_enabled(
                                online && ai_enabled,
                                theme::secondary_button("Expliquer avec l'IA"),
                            );
                            if ai_btn
                                .on_disabled_hover_text(
                                    "Activez d'abord l'Assistant IA dans l'onglet Assistant IA ou le Tableau de bord.",
                                )
                                .clicked()
                            {
                                state.ai_selected_threat = Some(threat.clone());
                                state.active_tab = Tab::AiPanel;
                                state.push_action(UiAction::RequestAiExplanation(threat.clone()));
                            }
                        });
                    });
                ui.add_space(6.0);
            }
        }
    });

    ui.add_space(12.0);

    // 4. Scheduled scans section
    theme::card_frame().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("Planification des analyses automatiques")
                    .size(15.5)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            if state.schedules_dirty {
                theme::status_badge(ui, "Modifications non enregistrées", WARNING_AMBER);
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(
                        online && state.schedules_dirty,
                        theme::primary_button("Enregistrer la planification (Admin)"),
                    )
                    .clicked()
                {
                    let draft = state.schedules_draft.clone();
                    state.push_action(UiAction::SaveSchedules(draft));
                }
            });
        });

        ui.label(
            RichText::new("Configurez des analyses régulières (quotidienne, hebdomadaire ou toutes les X heures).")
                .size(12.5)
                .color(TEXT_SECONDARY),
        );
        ui.add_space(8.0);

        let mut remove_idx: Option<usize> = None;

        for (idx, sched) in state.schedules_draft.iter_mut().enumerate() {
            Frame::new()
                .fill(BG_CARD_ALT)
                .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        let toggle = theme::toggle_switch(ui, sched.enabled, SUCCESS_GREEN, true);
                        if toggle.clicked() {
                            sched.enabled = !sched.enabled;
                            state.schedules_dirty = true;
                        }

                        ui.label(RichText::new(&sched.name).strong().color(TEXT_PRIMARY));

                        // Scan type combo
                        egui::ComboBox::from_id_salt(format!("sched_type_{}", idx))
                            .selected_text(sched.scan_type.label_fr())
                            .width(150.0)
                            .show_ui(ui, |ui| {
                                for st in [ScanType::Quick, ScanType::Full, ScanType::Usb] {
                                    if ui
                                        .selectable_value(&mut sched.scan_type, st, st.label_fr())
                                        .changed()
                                    {
                                        state.schedules_dirty = true;
                                    }
                                }
                            });

                        // Frequency selector
                        let freq_label = match sched.frequency {
                            ScheduleFrequency::Daily => "Quotidienne".to_string(),
                            ScheduleFrequency::Weekly => "Hebdomadaire".to_string(),
                            ScheduleFrequency::IntervalHours(h) => format!("Toutes les {} h", h),
                        };
                        egui::ComboBox::from_id_salt(format!("sched_freq_{}", idx))
                            .selected_text(freq_label)
                            .width(150.0)
                            .show_ui(ui, |ui| {
                                if ui
                                    .selectable_label(
                                        matches!(sched.frequency, ScheduleFrequency::Daily),
                                        "Quotidienne",
                                    )
                                    .clicked()
                                {
                                    sched.frequency = ScheduleFrequency::Daily;
                                    state.schedules_dirty = true;
                                }
                                if ui
                                    .selectable_label(
                                        matches!(sched.frequency, ScheduleFrequency::Weekly),
                                        "Hebdomadaire",
                                    )
                                    .clicked()
                                {
                                    sched.frequency = ScheduleFrequency::Weekly;
                                    state.schedules_dirty = true;
                                }
                                if ui
                                    .selectable_label(
                                        matches!(sched.frequency, ScheduleFrequency::IntervalHours(_)),
                                        "Toutes les X heures",
                                    )
                                    .clicked()
                                {
                                    sched.frequency = ScheduleFrequency::IntervalHours(12);
                                    state.schedules_dirty = true;
                                }
                            });

                        if let ScheduleFrequency::IntervalHours(ref mut hours) = sched.frequency {
                            ui.label(RichText::new("Intervalle (h) :").color(TEXT_SECONDARY));
                            if ui
                                .add(egui::DragValue::new(hours).range(1..=168))
                                .changed()
                            {
                                state.schedules_dirty = true;
                            }
                        } else {
                            ui.label(RichText::new("Heure :").color(TEXT_SECONDARY));
                            if ui
                                .add(egui::DragValue::new(&mut sched.hour).range(0..=23).suffix("h"))
                                .changed()
                            {
                                state.schedules_dirty = true;
                            }
                            if ui
                                .add(
                                    egui::DragValue::new(&mut sched.minute)
                                        .range(0..=59)
                                        .suffix("min"),
                                )
                                .changed()
                            {
                                state.schedules_dirty = true;
                            }
                        }

                        if ui.add(theme::secondary_button("Retirer")).clicked() {
                            remove_idx = Some(idx);
                        }
                    });
                });
            ui.add_space(6.0);
        }

        if let Some(i) = remove_idx {
            state.schedules_draft.remove(i);
            state.schedules_dirty = true;
        }

        ui.separator();
        ui.add_space(4.0);
        ui.label(
            RichText::new("Ajouter une planification")
                .size(13.5)
                .strong()
                .color(TEXT_PRIMARY),
        );
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut state.new_schedule_name)
                    .desired_width(180.0)
                    .hint_text("Nom de la tâche"),
            );
            egui::ComboBox::from_id_salt("new_sched_type")
                .selected_text(state.new_schedule_scan_type.label_fr())
                .width(145.0)
                .show_ui(ui, |ui| {
                    for st in [ScanType::Quick, ScanType::Full, ScanType::Usb] {
                        ui.selectable_value(&mut state.new_schedule_scan_type, st, st.label_fr());
                    }
                });

            let freq_txt = match state.new_schedule_freq_kind {
                0 => "Quotidienne",
                1 => "Hebdomadaire",
                _ => "Toutes les X heures",
            };
            egui::ComboBox::from_id_salt("new_sched_freq")
                .selected_text(freq_txt)
                .width(150.0)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut state.new_schedule_freq_kind, 0, "Quotidienne");
                    ui.selectable_value(&mut state.new_schedule_freq_kind, 1, "Hebdomadaire");
                    ui.selectable_value(
                        &mut state.new_schedule_freq_kind,
                        2,
                        "Toutes les X heures",
                    );
                });

            if state.new_schedule_freq_kind == 2 {
                ui.add(
                    egui::DragValue::new(&mut state.new_schedule_interval_hours)
                        .range(1..=168)
                        .suffix(" h"),
                );
            } else {
                ui.add(
                    egui::DragValue::new(&mut state.new_schedule_hour)
                        .range(0..=23)
                        .suffix("h"),
                );
                ui.add(
                    egui::DragValue::new(&mut state.new_schedule_minute)
                        .range(0..=59)
                        .suffix("min"),
                );
            }

            if ui.add(theme::secondary_button("+ Ajouter")).clicked() {
                let freq = match state.new_schedule_freq_kind {
                    0 => ScheduleFrequency::Daily,
                    1 => ScheduleFrequency::Weekly,
                    _ => ScheduleFrequency::IntervalHours(state.new_schedule_interval_hours.max(1)),
                };
                let id = format!(
                    "sched-{}",
                    chrono::Utc::now().timestamp_millis()
                );
                let name = if state.new_schedule_name.trim().is_empty() {
                    "Analyse planifiée".to_string()
                } else {
                    state.new_schedule_name.trim().to_string()
                };
                state.schedules_draft.push(ScanSchedule {
                    id,
                    name,
                    scan_type: state.new_schedule_scan_type,
                    custom_targets: Vec::new(),
                    frequency: freq,
                    hour: state.new_schedule_hour,
                    minute: state.new_schedule_minute,
                    enabled: true,
                    last_run: None,
                });
                state.schedules_dirty = true;
            }
        });
    });
}

fn metric_pill(ui: &mut Ui, label: &str, value: &str, color: egui::Color32) {
    Frame::new()
        .fill(BG_CARD_ALT)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("{} :", label)).size(12.0).color(TEXT_SECONDARY));
                ui.label(RichText::new(value).size(13.0).strong().color(color));
            });
        });
}
