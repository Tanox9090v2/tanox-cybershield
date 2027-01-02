use crate::state::{AppState, ExclusionKind, ToastLevel, UiAction};
use crate::theme::{
    self, PRIMARY_SKY, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY,
};
use cybershield_common::config::ExclusionRule;
use cybershield_common::models::{ReportFormat, Severity};
use egui::{RichText, Ui};

pub fn show(ui: &mut Ui, state: &mut AppState) {
    theme::section_header(
        ui,
        "Historique & Exclusions",
        "Consultez le journal des événements, exportez vos rapports et gérez vos exclusions locales",
    );

    let online = state.service_online;

    // 1. Export report card
    theme::section_card(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.label(
                    RichText::new("Exporter un rapport")
                        .size(14.5)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.label(
                    RichText::new("État de protection, détections, quarantaine et limites techniques.")
                        .size(12.0)
                        .color(TEXT_SECONDARY),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(online, theme::secondary_button("Exporter JSON"))
                    .clicked()
                {
                    if let Some(path) = rfd::FileDialog::new()
                        .set_title("Exporter le rapport JSON — Tanox CyberShield")
                        .set_file_name("tanox-cybershield-rapport.json")
                        .add_filter("JSON", &["json"])
                        .save_file()
                    {
                        state.push_action(UiAction::ExportReport {
                            format: ReportFormat::Json,
                            output_path: path.to_string_lossy().to_string(),
                        });
                    }
                }
                if ui
                    .add_enabled(online, theme::primary_button("Exporter HTML"))
                    .clicked()
                {
                    if let Some(path) = rfd::FileDialog::new()
                        .set_title("Exporter le rapport HTML — Tanox CyberShield")
                        .set_file_name("tanox-cybershield-rapport.html")
                        .add_filter("Page HTML", &["html"])
                        .save_file()
                    {
                        state.push_action(UiAction::ExportReport {
                            format: ReportFormat::Html,
                            output_path: path.to_string_lossy().to_string(),
                        });
                    }
                }
            });
        });
    });

    ui.add_space(12.0);

    // 2. Exclusions manager card
    theme::section_card(ui, |ui| {
        ui.label(
            RichText::new(format!("Exclusions locales ({})", state.config.exclusions.len()))
                .size(15.0)
                .strong()
                .color(TEXT_PRIMARY),
        );
        ui.label(
            RichText::new(
                "Excluez un chemin, une extension (.ext) ou une empreinte SHA-256 (confirmation UAC).",
            )
            .size(12.0)
            .color(TEXT_SECONDARY),
        );
        ui.add_space(8.0);

        ui.horizontal_wrapped(|ui| {
            egui::ComboBox::from_id_salt("excl_kind_combo")
                .selected_text(state.new_exclusion_kind.label_fr())
                .width(145.0)
                .show_ui(ui, |ui| {
                    for kind in [
                        ExclusionKind::Path,
                        ExclusionKind::Extension,
                        ExclusionKind::Sha256,
                    ] {
                        ui.selectable_value(&mut state.new_exclusion_kind, kind, kind.label_fr());
                    }
                });

            let hint = match state.new_exclusion_kind {
                ExclusionKind::Path => r"C:\Dossier ou C:\Outil\app.exe",
                ExclusionKind::Extension => ".iso ou .log",
                ExclusionKind::Sha256 => "64 caractères hexadécimaux SHA-256",
            };
            ui.add(
                egui::TextEdit::singleline(&mut state.new_exclusion_value)
                    .desired_width(230.0)
                    .hint_text(hint),
            );

            if state.new_exclusion_kind == ExclusionKind::Path {
                if ui.add(theme::secondary_button("Dossier")).clicked() {
                    if let Some(dir) = rfd::FileDialog::new()
                        .set_title("Choisir un dossier à exclure")
                        .pick_folder()
                    {
                        state.new_exclusion_value = dir.to_string_lossy().to_string();
                    }
                }
                if ui.add(theme::secondary_button("Fichier")).clicked() {
                    if let Some(file) = rfd::FileDialog::new()
                        .set_title("Choisir un fichier à exclure")
                        .pick_file()
                    {
                        state.new_exclusion_value = file.to_string_lossy().to_string();
                    }
                }
            }

            if ui
                .add_enabled(online, theme::primary_button("+ Ajouter"))
                .clicked()
            {
                let val = state.new_exclusion_value.trim().to_string();
                if val.is_empty() {
                    state.push_action(UiAction::ShowToast {
                        title: "Exclusion invalide".to_string(),
                        message: "Veuillez saisir un chemin, une extension ou un SHA-256."
                            .to_string(),
                        level: ToastLevel::Warning,
                        critical: false,
                    });
                } else {
                    let rule = match state.new_exclusion_kind {
                        ExclusionKind::Path => Some(ExclusionRule::Path(val)),
                        ExclusionKind::Extension => {
                            let ext = if val.starts_with('.') {
                                val.to_lowercase()
                            } else {
                                format!(".{}", val.to_lowercase())
                            };
                            Some(ExclusionRule::Extension(ext))
                        }
                        ExclusionKind::Sha256 => {
                            let hex = val.to_lowercase();
                            if hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
                                Some(ExclusionRule::Sha256(hex))
                            } else {
                                state.push_action(UiAction::ShowToast {
                                    title: "SHA-256 invalide".to_string(),
                                    message: "Une empreinte SHA-256 doit contenir exactement 64 caractères hexadécimaux.".to_string(),
                                    level: ToastLevel::Warning,
                                    critical: false,
                                });
                                None
                            }
                        }
                    };
                    if let Some(r) = rule {
                        state.new_exclusion_value.clear();
                        state.push_action(UiAction::AddExclusion(r));
                    }
                }
            }
        });

        ui.add_space(8.0);

        let exclusions = state.config.exclusions.clone();
        if exclusions.is_empty() {
            ui.label(
                RichText::new("Aucune exclusion configurée.")
                    .size(12.0)
                    .color(TEXT_MUTED),
            );
        } else {
            for rule in exclusions {
                let (kind_lbl, val_str) = match &rule {
                    ExclusionRule::Path(p) => ("Chemin", p.as_str()),
                    ExclusionRule::Extension(e) => ("Extension", e.as_str()),
                    ExclusionRule::Sha256(h) => ("SHA-256", h.as_str()),
                };
                theme::elevated_card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        theme::status_pill(ui, kind_lbl, PRIMARY_SKY);
                        ui.label(
                            RichText::new(theme::truncate_middle(val_str, 54))
                                .size(12.0)
                                .monospace()
                                .color(TEXT_PRIMARY),
                        )
                        .on_hover_text(val_str);
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .add_enabled(online, theme::secondary_button("Supprimer"))
                                .clicked()
                            {
                                state.push_action(UiAction::RemoveExclusion(rule.clone()));
                            }
                        });
                    });
                });
                ui.add_space(4.0);
            }
        }
    });

    ui.add_space(12.0);

    // 3. History journal card
    theme::section_card(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!("Journal des événements ({})", state.history.len()))
                    .size(15.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(6.0);
            ui.add(
                egui::TextEdit::singleline(&mut state.history_search)
                    .desired_width(220.0)
                    .hint_text("Rechercher dans le journal..."),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(online, theme::secondary_button("Actualiser"))
                    .clicked()
                {
                    state.push_action(UiAction::RefreshHistory);
                }
            });
        });

        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            if ui
                .selectable_label(state.history_severity_filter.is_none(), "Toutes gravités")
                .clicked()
            {
                state.history_severity_filter = None;
            }
            for sev in [
                Severity::Critical,
                Severity::High,
                Severity::Medium,
                Severity::Low,
            ] {
                if ui
                    .selectable_label(state.history_severity_filter == Some(sev), sev.label_fr())
                    .clicked()
                {
                    state.history_severity_filter = Some(sev);
                }
            }
        });

        ui.add_space(8.0);

        let search = state.history_search.trim().to_lowercase();
        let filtered: Vec<_> = state
            .history
            .iter()
            .filter(|ev| {
                let sev_ok = state
                    .history_severity_filter
                    .map(|s| ev.severity == s)
                    .unwrap_or(true);
                let txt_ok = search.is_empty()
                    || ev.message.to_lowercase().contains(&search)
                    || ev.category.to_lowercase().contains(&search)
                    || ev
                        .details
                        .as_deref()
                        .map(|d| d.to_lowercase().contains(&search))
                        .unwrap_or(false);
                sev_ok && txt_ok
            })
            .cloned()
            .collect();

        if filtered.is_empty() {
            ui.label(
                RichText::new("Aucun événement correspondant dans le journal.")
                    .size(12.5)
                    .color(TEXT_SECONDARY),
            );
        } else {
            for ev in filtered {
                theme::elevated_card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        theme::severity_badge(ui, ev.severity);
                        theme::status_pill(ui, &ev.category, PRIMARY_SKY);
                        ui.label(RichText::new(&ev.message).size(12.5).strong().color(TEXT_PRIMARY));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                RichText::new(theme::format_datetime_local(ev.timestamp))
                                    .size(11.0)
                                    .color(TEXT_MUTED),
                            );
                        });
                    });
                    if let Some(details) = &ev.details {
                        if !details.trim().is_empty() {
                            ui.add_space(3.0);
                            ui.label(
                                RichText::new(theme::truncate_middle(details, 92))
                                    .size(11.5)
                                    .monospace()
                                    .color(TEXT_SECONDARY),
                            )
                            .on_hover_text(details);
                        }
                    }
                });
                ui.add_space(4.0);
            }
        }
    });
}
