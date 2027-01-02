use crate::state::{AppState, Tab, UiAction};
use crate::theme::{
    self, BG_CARD, BG_ELEVATED, BORDER_SUBTLE, DANGER_RED, PRIMARY_SKY, SUCCESS_GREEN, TEXT_MUTED,
    TEXT_PRIMARY, TEXT_SECONDARY, WARNING_AMBER,
};
use cybershield_common::config::{ExclusionRule, ScanSchedule, ScheduleFrequency};
use cybershield_common::models::{ScanStatus, ScanType};
use egui::{CornerRadius, Frame, Margin, RichText, Stroke, Ui};

pub fn show(ui: &mut Ui, state: &mut AppState) {
    theme::section_header(
        ui,
        "Analyses",
        "Lancez une analyse à la demande, suivez la progression et gérez vos tâches planifiées",
    );

    let online = state.service_online;
    let progress = state.scan_progress.clone();
    let is_running = progress.status == ScanStatus::Running;
    let is_paused = progress.status == ScanStatus::Paused;
    let is_active = is_running || is_paused;
    let can_start = online && !is_active;

    // 1. 4-Column Scan Type Cards (Rapide, Complète, Personnalisée, Clé USB)
    ui.columns(4, |cols| {
        scan_type_card(
            &mut cols[0],
            "Analyse rapide",
            "Téléchargements, Bureau, Temp & démarrage.",
            "Lancer",
            true,
            can_start,
            || {
                state.push_action(UiAction::StartScan {
                    scan_type: ScanType::Quick,
                    targets: Vec::new(),
                });
            },
        );

        scan_type_card(
            &mut cols[1],
            "Analyse complète",
            "Inspection approfondie des disques locaux.",
            "Lancer",
            false,
            can_start,
            || {
                state.push_action(UiAction::StartScan {
                    scan_type: ScanType::Full,
                    targets: Vec::new(),
                });
            },
        );

        // Custom scan card with Dossier / Fichier actions
        Frame::new()
            .fill(BG_CARD)
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::same(14))
            .show(&mut cols[2], |ui| {
                ui.set_width(ui.available_width());
                ui.set_min_height(104.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 5.0;
                    ui.label(
                        RichText::new("Personnalisée")
                            .size(13.5)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.label(
                        RichText::new("Choisissez un dossier ou un fichier précis.")
                            .size(11.5)
                            .color(TEXT_SECONDARY),
                    );
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        if ui
                            .add_enabled(can_start, theme::secondary_button("Dossier"))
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
                            .add_enabled(can_start, theme::secondary_button("Fichier"))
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
                    });
                });
            });

        scan_type_card(
            &mut cols[3],
            "Clé USB",
            "Analyse les supports amovibles connectés.",
            "Analyser",
            false,
            can_start,
            || {
                state.push_action(UiAction::StartScan {
                    scan_type: ScanType::Usb,
                    targets: Vec::new(),
                });
            },
        );
    });

    ui.add_space(12.0);

    // 2. Live scan status & progress card
    theme::section_card(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            let scan_label = progress
                .scan_type
                .map(|t| t.label_fr())
                .unwrap_or("Aucune analyse en cours");
            ui.label(
                RichText::new(scan_label)
                    .size(15.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            let (st_text, st_col) = match progress.status {
                ScanStatus::Idle => ("Prêt", TEXT_SECONDARY),
                ScanStatus::Running => ("En cours", PRIMARY_SKY),
                ScanStatus::Paused => ("En pause", WARNING_AMBER),
                ScanStatus::Completed => ("Terminée", SUCCESS_GREEN),
                ScanStatus::Cancelled => ("Annulée", WARNING_AMBER),
                ScanStatus::Error => ("Erreur", DANGER_RED),
            };
            theme::status_pill(ui, st_text, st_col);

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(online && is_active, theme::danger_button("Annuler"))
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
                } else if ui
                    .add_enabled(online && is_running, theme::warning_button("Pause"))
                    .clicked()
                {
                    state.push_action(UiAction::PauseScan);
                }
            });
        });

        ui.add_space(10.0);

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
            _ => PRIMARY_SKY,
        };
        theme::progress_bar_rect(ui, fraction, bar_color);

        ui.add_space(10.0);

        ui.columns(4, |cols| {
            compact_metric(
                &mut cols[0],
                "Fichiers analysés",
                &progress.files_scanned.to_string(),
                PRIMARY_SKY,
            );
            compact_metric(
                &mut cols[1],
                "Ignorés",
                &progress.files_skipped.to_string(),
                TEXT_SECONDARY,
            );
            compact_metric(
                &mut cols[2],
                "Volume",
                &theme::format_bytes(progress.bytes_scanned),
                TEXT_PRIMARY,
            );
            compact_metric(
                &mut cols[3],
                "Menaces",
                &progress.threats.len().to_string(),
                if progress.threats.is_empty() {
                    SUCCESS_GREEN
                } else {
                    DANGER_RED
                },
            );
        });

        if !progress.current_file.is_empty() {
            ui.add_space(8.0);
            let shown = theme::truncate_middle(&progress.current_file, 78);
            ui.label(
                RichText::new(format!("En cours : {}", shown))
                    .size(11.5)
                    .monospace()
                    .color(TEXT_MUTED),
            )
            .on_hover_text(&progress.current_file);
        }

        if let Some(err) = &progress.error_message {
            ui.add_space(6.0);
            ui.label(RichText::new(format!("Erreur : {}", err)).color(DANGER_RED));
        }
    });

    ui.add_space(12.0);

    // 3. Threat result rows (Quarantaine / Exclure / Expliquer (IA))
    let ai_enabled = state.is_ai_enabled();
    theme::section_card(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!("Menaces détectées ({})", progress.threats.len()))
                    .size(15.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            if progress.threats.is_empty() {
                theme::status_pill(ui, "Aucune menace", SUCCESS_GREEN);
            } else {
                theme::status_pill(ui, "Action requise", DANGER_RED);
            }
        });

        ui.add_space(8.0);

        if progress.threats.is_empty() {
            ui.label(
                RichText::new(
                    "Aucune menace détectée lors de cette analyse. Les fichiers suspects ne sont jamais supprimés sans votre confirmation.",
                )
                .size(12.5)
                .color(TEXT_SECONDARY),
            );
        } else {
            for threat in &progress.threats {
                theme::elevated_card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        theme::severity_badge(ui, threat.severity);
                        ui.label(
                            RichText::new(&threat.threat_name)
                                .size(13.5)
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        theme::status_pill(ui, &threat.engine, PRIMARY_SKY);
                        if threat.quarantined {
                            theme::status_pill(ui, "En quarantaine", SUCCESS_GREEN);
                        }
                    });
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(theme::truncate_middle(&threat.file_path, 76))
                            .size(11.5)
                            .monospace()
                            .color(TEXT_SECONDARY),
                    )
                    .on_hover_text(&threat.file_path);
                    ui.label(
                        RichText::new(format!(
                            "{} • {} • SHA-256 : {}...",
                            threat.reason,
                            theme::format_bytes(threat.file_size),
                            threat.sha256.chars().take(16).collect::<String>()
                        ))
                        .size(11.5)
                        .color(TEXT_MUTED),
                    );
                    if !threat.matched_rules.is_empty() {
                        ui.label(
                            RichText::new(format!("Règles : {}", threat.matched_rules.join(", ")))
                                .size(11.0)
                                .color(TEXT_MUTED),
                        );
                    }
                    ui.add_space(8.0);
                    ui.horizontal_wrapped(|ui| {
                        if threat.quarantined {
                            ui.add_enabled(false, theme::secondary_button("En quarantaine"));
                        } else if ui
                            .add_enabled(online, theme::warning_button("Quarantaine"))
                            .clicked()
                        {
                            state.push_action(UiAction::QuarantineThreat(threat.clone()));
                        }

                        if ui
                            .add_enabled(online, theme::secondary_button("Exclure"))
                            .on_hover_text("Ajouter ce chemin aux exclusions locales (confirmation UAC)")
                            .clicked()
                        {
                            state.push_action(UiAction::AddExclusion(ExclusionRule::Path(
                                threat.file_path.clone(),
                            )));
                        }

                        let ai_btn = ui.add_enabled(
                            online && ai_enabled,
                            theme::secondary_button("Expliquer (IA)"),
                        );
                        if ai_btn
                            .on_disabled_hover_text(
                                "Activez l'Assistant IA dans le Tableau de bord ou l'onglet Assistant IA.",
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

    // 4. Scheduled scans card
    theme::section_card(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("Analyses planifiées")
                    .size(15.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            if state.schedules_dirty {
                theme::status_pill(ui, "Non enregistré", WARNING_AMBER);
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(
                        online && state.schedules_dirty,
                        theme::primary_button("Enregistrer (Admin)"),
                    )
                    .clicked()
                {
                    let draft = state.schedules_draft.clone();
                    state.push_action(UiAction::SaveSchedules(draft));
                }
            });
        });

        ui.add_space(6.0);

        let mut remove_idx: Option<usize> = None;

        for (idx, sched) in state.schedules_draft.iter_mut().enumerate() {
            theme::elevated_card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    if theme::modern_toggle(ui, &mut sched.enabled).clicked() {
                        state.schedules_dirty = true;
                    }

                    ui.label(RichText::new(&sched.name).strong().color(TEXT_PRIMARY));

                    egui::ComboBox::from_id_salt(format!("sched_type_{}", idx))
                        .selected_text(sched.scan_type.label_fr())
                        .width(130.0)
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

                    let freq_label = match sched.frequency {
                        ScheduleFrequency::Daily => "Quotidienne".to_string(),
                        ScheduleFrequency::Weekly => "Hebdomadaire".to_string(),
                        ScheduleFrequency::IntervalHours(h) => format!("Toutes les {} h", h),
                    };
                    egui::ComboBox::from_id_salt(format!("sched_freq_{}", idx))
                        .selected_text(freq_label)
                        .width(130.0)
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
                                    "Toutes les X h",
                                )
                                .clicked()
                            {
                                sched.frequency = ScheduleFrequency::IntervalHours(12);
                                state.schedules_dirty = true;
                            }
                        });

                    if let ScheduleFrequency::IntervalHours(ref mut hours) = sched.frequency {
                        if ui
                            .add(egui::DragValue::new(hours).range(1..=168).suffix(" h"))
                            .changed()
                        {
                            state.schedules_dirty = true;
                        }
                    } else {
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
                                    .suffix("m"),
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
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut state.new_schedule_name)
                    .desired_width(150.0)
                    .hint_text("Nom de la tâche"),
            );
            egui::ComboBox::from_id_salt("new_sched_type")
                .selected_text(state.new_schedule_scan_type.label_fr())
                .width(125.0)
                .show_ui(ui, |ui| {
                    for st in [ScanType::Quick, ScanType::Full, ScanType::Usb] {
                        ui.selectable_value(&mut state.new_schedule_scan_type, st, st.label_fr());
                    }
                });

            let freq_txt = match state.new_schedule_freq_kind {
                0 => "Quotidienne",
                1 => "Hebdomadaire",
                _ => "Toutes les X h",
            };
            egui::ComboBox::from_id_salt("new_sched_freq")
                .selected_text(freq_txt)
                .width(125.0)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut state.new_schedule_freq_kind, 0, "Quotidienne");
                    ui.selectable_value(&mut state.new_schedule_freq_kind, 1, "Hebdomadaire");
                    ui.selectable_value(&mut state.new_schedule_freq_kind, 2, "Toutes les X h");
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
                        .suffix("m"),
                );
            }

            if ui.add(theme::secondary_button("+ Ajouter")).clicked() {
                let freq = match state.new_schedule_freq_kind {
                    0 => ScheduleFrequency::Daily,
                    1 => ScheduleFrequency::Weekly,
                    _ => ScheduleFrequency::IntervalHours(state.new_schedule_interval_hours.max(1)),
                };
                let id = format!("sched-{}", chrono::Utc::now().timestamp_millis());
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

fn scan_type_card(
    ui: &mut Ui,
    title: &str,
    description: &str,
    btn_label: &str,
    primary: bool,
    enabled: bool,
    mut on_click: impl FnMut(),
) {
    Frame::new()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.set_min_height(104.0);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 5.0;
                ui.label(RichText::new(title).size(13.5).strong().color(TEXT_PRIMARY));
                ui.label(RichText::new(description).size(11.5).color(TEXT_SECONDARY));
                ui.add_space(4.0);
                let btn = if primary {
                    theme::primary_button(btn_label)
                } else {
                    theme::secondary_button(btn_label)
                };
                if ui.add_enabled(enabled, btn).clicked() {
                    on_click();
                }
            });
        });
}

fn compact_metric(ui: &mut Ui, label: &str, value: &str, color: egui::Color32) {
    Frame::new()
        .fill(BG_ELEVATED)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.label(RichText::new(label).size(11.0).color(TEXT_SECONDARY));
                ui.label(RichText::new(value).size(15.0).strong().color(color));
            });
        });
}
