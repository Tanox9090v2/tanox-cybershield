use crate::state::{AppState, UiAction};
use crate::theme::{
    self, ACCENT_CYAN, BG_CARD_ALT, BORDER_SUBTLE, SUCCESS_GREEN, TEXT_PRIMARY, TEXT_SECONDARY,
};
use egui::{CornerRadius, Frame, Margin, RichText, Stroke, Ui};

pub fn show(ui: &mut Ui, state: &mut AppState) {
    theme::section_header(
        ui,
        "Quarantaine chiffrée (AES-256-GCM)",
        "Les fichiers suspects sont isolés et chiffrés localement. Aucune suppression définitive n'est jamais effectuée sans votre double confirmation explicite.",
    );

    let online = state.service_online;

    theme::card_frame().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!("{} fichier(s) isolé(s)", state.quarantine.len()))
                    .size(15.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(10.0);
            ui.add(
                egui::TextEdit::singleline(&mut state.quarantine_search)
                    .desired_width(260.0)
                    .hint_text("Filtrer par nom, menace ou chemin..."),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(online, theme::secondary_button("Actualiser"))
                    .clicked()
                {
                    state.push_action(UiAction::RefreshAll);
                }
            });
        });
    });

    ui.add_space(10.0);

    let filter = state.quarantine_search.trim().to_lowercase();
    let entries: Vec<_> = state
        .quarantine
        .iter()
        .filter(|q| {
            filter.is_empty()
                || q.file_name.to_lowercase().contains(&filter)
                || q.threat_name.to_lowercase().contains(&filter)
                || q.original_path.to_lowercase().contains(&filter)
        })
        .cloned()
        .collect();

    if entries.is_empty() {
        theme::card_frame().show(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(14.0);
                theme::status_badge(ui, "Coffre vide", SUCCESS_GREEN);
                ui.add_space(6.0);
                ui.label(
                    RichText::new(if state.quarantine.is_empty() {
                        "Aucun fichier n'est actuellement isolé en quarantaine."
                    } else {
                        "Aucun élément ne correspond à votre recherche."
                    })
                    .size(13.5)
                    .color(TEXT_SECONDARY),
                );
                ui.add_space(14.0);
            });
        });
        return;
    }

    for entry in entries {
        Frame::new()
            .fill(BG_CARD_ALT)
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::same(14))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    theme::severity_badge(ui, entry.severity);
                    ui.label(
                        RichText::new(&entry.file_name)
                            .size(15.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    theme::status_badge(ui, &entry.threat_name, ACCENT_CYAN);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new(theme::format_datetime_local(entry.quarantined_at))
                                .size(12.0)
                                .color(TEXT_SECONDARY),
                        );
                    });
                });

                ui.add_space(6.0);
                ui.label(
                    RichText::new(format!("Emplacement d'origine : {}", entry.original_path))
                        .size(12.0)
                        .monospace()
                        .color(TEXT_SECONDARY),
                );
                ui.label(
                    RichText::new(format!(
                        "Taille : {} • Motif : {}",
                        theme::format_bytes(entry.original_size),
                        entry.reason
                    ))
                    .size(12.5)
                    .color(TEXT_SECONDARY),
                );
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!("SHA-256 : {}", entry.sha256))
                            .size(11.5)
                            .monospace()
                            .color(TEXT_SECONDARY),
                    );
                    if ui.small_button("Copier SHA-256").clicked() {
                        ui.ctx().copy_text(entry.sha256.clone());
                    }
                });

                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(
                            online,
                            theme::secondary_button("Restaurer à l'emplacement d'origine"),
                        )
                        .on_hover_text("Déchiffre le fichier et le replace à son chemin d'origine (confirmation UAC)")
                        .clicked()
                    {
                        state.push_action(UiAction::OpenRestoreQuarantineModal(entry.clone()));
                    }

                    if ui
                        .add_enabled(online, theme::danger_button("Supprimer définitivement"))
                        .on_hover_text("Ouvre une fenêtre de double confirmation obligatoire (action irréversible)")
                        .clicked()
                    {
                        state.push_action(UiAction::OpenDeleteQuarantineModal(entry.clone()));
                    }
                });
            });
        ui.add_space(8.0);
    }
}
