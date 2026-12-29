use crate::state::{AppState, UiAction};
use crate::theme::{
    self, ACCENT_CYAN, SUCCESS_GREEN, TEXT_PRIMARY, TEXT_SECONDARY, WARNING_AMBER,
};
use cybershield_common::{APP_NAME, APP_VERSION, HONEST_LIMITATIONS_FR};
use egui::{Color32, RichText, Ui};

pub fn show(ui: &mut Ui, state: &mut AppState) {
    theme::section_header(
        ui,
        "Base de signatures & Paramètres",
        "Gestion de la base hors ligne YARA-X / SHA-256, moteur complémentaire ClamAV, confidentialité et licences",
    );

    let online = state.service_online;
    let sig_db = state
        .status
        .as_ref()
        .map(|s| s.signature_db.clone())
        .unwrap_or_default();
    let clamav_available = state
        .status
        .as_ref()
        .map(|s| s.clamav_available)
        .unwrap_or(false);

    // 1. Offline signature database card
    theme::card_frame().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("Base de signatures hors ligne")
                    .size(15.5)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            theme::status_badge(
                ui,
                &format!("Slot actif : {}", sig_db.active_slot),
                ACCENT_CYAN,
            );
            if state.signature_busy {
                ui.spinner();
                ui.label(
                    RichText::new("Mise à jour en cours...")
                        .size(12.0)
                        .color(ACCENT_CYAN),
                );
            }
        });

        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            theme::kpi_box(
                ui,
                "Version de la base",
                &sig_db.version,
                &sig_db.updated_at,
                ACCENT_CYAN,
            );
            theme::kpi_box(
                ui,
                "Règles YARA-X",
                &sig_db.yara_rules_count.to_string(),
                "Détection heuristique & familles",
                SUCCESS_GREEN,
            );
            theme::kpi_box(
                ui,
                "Empreintes SHA-256",
                &sig_db.hash_signatures_count.to_string(),
                "Correspondance cryptographique",
                SUCCESS_GREEN,
            );
        });

        if let Some(last_res) = &sig_db.last_update_result {
            ui.add_space(6.0);
            ui.label(
                RichText::new(format!("Dernier résultat de mise à jour : {}", last_res))
                    .size(12.5)
                    .color(TEXT_SECONDARY),
            );
        }
        if let Some(fb) = &state.signature_feedback {
            ui.add_space(4.0);
            ui.label(RichText::new(fb).size(12.5).color(ACCENT_CYAN));
        }

        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    online && !state.signature_busy,
                    theme::primary_button("Mettre à jour les signatures (sources publiques)"),
                )
                .on_hover_text("Télécharge les listes publiques vérifiées avec bascule atomique (confirmation UAC)")
                .clicked()
            {
                state.push_action(UiAction::UpdateSignaturesNow);
            }

            if ui
                .add_enabled(
                    online && !state.signature_busy && sig_db.can_rollback,
                    theme::secondary_button("Revenir à la base précédente (Rollback)"),
                )
                .on_disabled_hover_text("Aucun slot précédent disponible pour revenir en arrière.")
                .clicked()
            {
                state.push_action(UiAction::RollbackSignatures);
            }
        });

        // Configured public sources summary
        if !state.config.updates.sources.is_empty() {
            ui.add_space(8.0);
            ui.label(
                RichText::new("Sources publiques configurées :")
                    .size(12.5)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            for src in &state.config.updates.sources {
                ui.label(
                    RichText::new(format!(
                        "• {} [{}] — {}",
                        src.name, src.license, src.url
                    ))
                    .size(11.5)
                    .color(TEXT_SECONDARY),
                );
            }
        }
    });

    ui.add_space(10.0);

    // 2. Optional external ClamAV CLI card
    theme::card_frame().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("ClamAV complémentaire (CLI externe — Licence GPL)")
                    .size(15.5)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            theme::status_badge(
                ui,
                if clamav_available {
                    "ClamAV détecté"
                } else {
                    "Non détecté sur ce PC"
                },
                if clamav_available {
                    SUCCESS_GREEN
                } else {
                    WARNING_AMBER
                },
            );
        });
        ui.add_space(4.0);
        ui.label(
            RichText::new("Si ClamAV est installé séparément sur votre machine, Tanox CyberShield peut l'appeler en processus externe (clamscan.exe / clamdscan.exe) en complément du moteur natif Rust, dans le strict respect de la licence GPL.")
                .size(12.5)
                .color(TEXT_SECONDARY),
        );
        ui.add_space(8.0);

        ui.horizontal_wrapped(|ui| {
            let toggle = theme::toggle_switch(ui, state.clamav_enabled_draft, ACCENT_CYAN, online);
            if toggle.clicked() {
                state.clamav_enabled_draft = !state.clamav_enabled_draft;
            }
            ui.label(
                RichText::new(if state.clamav_enabled_draft {
                    "Activer l'analyse complémentaire ClamAV"
                } else {
                    "ClamAV externe désactivé"
                })
                .color(TEXT_PRIMARY),
            );
        });

        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Chemin binaire (optionnel) :").color(TEXT_SECONDARY));
            ui.add(
                egui::TextEdit::singleline(&mut state.clamav_binary_draft)
                    .desired_width(340.0)
                    .hint_text(r"Ex: C:\Program Files\ClamAV\clamscan.exe (auto si vide)"),
            );
            if ui.add(theme::secondary_button("Parcourir...")).clicked() {
                if let Some(file) = rfd::FileDialog::new()
                    .set_title("Sélectionner clamscan.exe ou clamdscan.exe")
                    .add_filter("Exécutable", &["exe"])
                    .pick_file()
                {
                    state.clamav_binary_draft = file.to_string_lossy().to_string();
                }
            }
            if ui
                .add_enabled(online, theme::primary_button("Enregistrer (Admin)"))
                .clicked()
            {
                state.push_action(UiAction::SaveClamAvConfig);
            }
        });
    });

    ui.add_space(10.0);

    // 3. Privacy & Open-source Licenses card
    theme::card_frame().show(ui, |ui| {
        ui.label(
            RichText::new(format!(
                "Confidentialité, Sécurité & Licences — {} v{}",
                APP_NAME, APP_VERSION
            ))
            .size(15.5)
            .strong()
            .color(TEXT_PRIMARY),
        );
        ui.add_space(6.0);

        let bullets = [
            "Fonctionnement 100 % hors ligne par défaut : toutes les analyses (SHA-256, YARA-X, heuristiques PE, entropie, comportements) s'exécutent localement sur votre ordinateur.",
            "Zéro télémétrie, zéro compte utilisateur, zéro serveur distant requis.",
            "Clé API IA facultative chiffrée localement via Windows DPAPI (jamais stockée en clair) et consentement explicite avec aperçu JSON avant tout appel vers une API distante.",
            "Quarantaine chiffrée localement en AES-256-GCM avec restauration à l'emplacement d'origine et suppression uniquement après double confirmation.",
            "Licences respectées : cœur et interface sous licence MIT, moteur YARA-X sous licence BSD-3-Clause, flux publics MalwareBazaar sous CC0-1.0, ClamAV uniquement via appel CLI externe optionnel (GPL).",
        ];

        for item in bullets {
            ui.label(RichText::new(format!("• {}", item)).size(12.5).color(TEXT_SECONDARY));
        }

        ui.add_space(8.0);
        theme::tinted_card_frame(
            Color32::from_rgb(0x11, 0x1D, 0x33),
            Color32::from_rgb(0x2D, 0x45, 0x6B),
        )
        .show(ui, |ui| {
            ui.label(
                RichText::new(HONEST_LIMITATIONS_FR)
                    .size(12.0)
                    .color(TEXT_SECONDARY),
            );
        });
    });
}
