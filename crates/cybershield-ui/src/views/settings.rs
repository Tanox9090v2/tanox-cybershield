use crate::state::{AppState, UiAction};
use crate::theme::{
    self, PRIMARY_SKY, SUCCESS_GREEN, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY, WARNING_AMBER,
};
use cybershield_common::{APP_NAME, APP_VERSION, HONEST_LIMITATIONS_FR};
use egui::{Color32, RichText, Ui};

pub fn show(ui: &mut Ui, state: &mut AppState) {
    theme::section_header(
        ui,
        "Paramètres & Signatures",
        "Base hors ligne YARA-X / SHA-256, moteur complémentaire ClamAV, confidentialité et licences",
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
    theme::section_card(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("Base de signatures hors ligne")
                    .size(15.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            theme::status_pill(
                ui,
                &format!("Slot {}", sig_db.active_slot),
                PRIMARY_SKY,
            );
            if state.signature_busy {
                ui.spinner();
                ui.label(
                    RichText::new("Mise à jour...")
                        .size(12.0)
                        .color(PRIMARY_SKY),
                );
            }
        });

        ui.add_space(10.0);
        ui.columns(3, |cols| {
            theme::kpi_box(
                &mut cols[0],
                "Version",
                &sig_db.version,
                &sig_db.updated_at,
                PRIMARY_SKY,
            );
            theme::kpi_box(
                &mut cols[1],
                "Règles YARA-X",
                &sig_db.yara_rules_count.to_string(),
                "Heuristique & familles",
                SUCCESS_GREEN,
            );
            theme::kpi_box(
                &mut cols[2],
                "Signatures SHA-256",
                &sig_db.hash_signatures_count.to_string(),
                "Empreintes locales",
                SUCCESS_GREEN,
            );
        });

        if let Some(last_res) = &sig_db.last_update_result {
            ui.add_space(8.0);
            ui.label(
                RichText::new(format!("Dernière mise à jour : {}", last_res))
                    .size(12.0)
                    .color(TEXT_SECONDARY),
            );
        }
        if let Some(fb) = &state.signature_feedback {
            ui.add_space(4.0);
            ui.label(RichText::new(fb).size(12.0).color(PRIMARY_SKY));
        }

        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    online && !state.signature_busy,
                    theme::primary_button("Mettre à jour les signatures"),
                )
                .on_hover_text(
                    "Télécharge les sources publiques vérifiées avec bascule atomique (UAC)",
                )
                .clicked()
            {
                state.push_action(UiAction::UpdateSignaturesNow);
            }

            if ui
                .add_enabled(
                    online && !state.signature_busy && sig_db.can_rollback,
                    theme::secondary_button("Revenir à la base précédente"),
                )
                .on_disabled_hover_text("Aucun slot précédent disponible.")
                .clicked()
            {
                state.push_action(UiAction::RollbackSignatures);
            }
        });

        if !state.config.updates.sources.is_empty() {
            ui.add_space(8.0);
            egui::CollapsingHeader::new(
                RichText::new(format!(
                    "Sources publiques configurées ({})",
                    state.config.updates.sources.len()
                ))
                .size(12.0)
                .color(TEXT_SECONDARY),
            )
            .id_salt("sig_sources_list")
            .default_open(false)
            .show(ui, |ui| {
                for src in &state.config.updates.sources {
                    ui.label(
                        RichText::new(format!("• {} [{}] — {}", src.name, src.license, src.url))
                            .size(11.5)
                            .color(TEXT_MUTED),
                    );
                }
            });
        }
    });

    ui.add_space(12.0);

    // 1b. Automatic updates card (signatures + software via GitHub Releases SHA-256)
    theme::section_card(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("Mises à jour automatiques")
                    .size(15.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            theme::status_pill(
                ui,
                if state.config.auto_update_signatures || state.config.auto_check_app_updates {
                    "Auto actif"
                } else {
                    "Manuel"
                },
                if state.config.auto_update_signatures || state.config.auto_check_app_updates {
                    SUCCESS_GREEN
                } else {
                    WARNING_AMBER
                },
            );
            if state.app_update_busy {
                ui.spinner();
            }
        });
        ui.add_space(6.0);
        ui.label(
            RichText::new(
                "Vérifie automatiquement les nouvelles signatures et versions GitHub Releases quand Internet est disponible (100 % silencieux hors ligne, vérification SHA-256 obligatoire).",
            )
            .size(12.0)
            .color(TEXT_SECONDARY),
        );
        ui.add_space(10.0);

        let mut auto_sig = state.config.auto_update_signatures;
        let mut auto_app = state.config.auto_check_app_updates;
        let mut interval = state.config.effective_auto_update_interval_hours();
        let mut changed = false;

        ui.horizontal(|ui| {
            if theme::modern_toggle(ui, &mut auto_sig).changed() {
                changed = true;
            }
            ui.label(
                RichText::new("Mise à jour automatique des signatures en arrière-plan")
                    .size(12.5)
                    .color(TEXT_PRIMARY),
            );
        });
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if theme::modern_toggle(ui, &mut auto_app).changed() {
                changed = true;
            }
            ui.label(
                RichText::new("Vérification automatique des nouvelles versions du logiciel (GitHub Releases)")
                    .size(12.5)
                    .color(TEXT_PRIMARY),
            );
        });
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("Intervalle de vérification :")
                    .size(12.0)
                    .color(TEXT_SECONDARY),
            );
            for h in [1u32, 6, 12, 24] {
                if ui
                    .selectable_label(interval == h, format!("{} h", h))
                    .clicked()
                {
                    interval = h;
                    changed = true;
                }
            }
        });

        if changed {
            state.push_action(UiAction::SaveAutoUpdateConfig {
                auto_signatures: auto_sig,
                auto_app,
                interval_hours: interval,
            });
        }

        if let Some(upd) = &state.app_update_info {
            ui.add_space(8.0);
            let msg = if upd.update_available {
                format!(
                    "Version v{} disponible (actuelle : v{})",
                    upd.latest_version, upd.current_version
                )
            } else {
                format!(
                    "Logiciel à jour (v{}) — dernière vérification : {}",
                    upd.current_version,
                    upd.checked_at.format("%d/%m/%Y %H:%M UTC")
                )
            };
            ui.label(
                RichText::new(msg)
                    .size(12.0)
                    .color(if upd.update_available { PRIMARY_SKY } else { SUCCESS_GREEN }),
            );
        }

        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    online && !state.app_update_busy,
                    theme::secondary_button("Vérifier les mises à jour"),
                )
                .clicked()
            {
                state.push_action(UiAction::CheckAppUpdate);
            }
            if let Some(upd) = state.app_update_info.clone() {
                if upd.update_available {
                    if let Some(path) = upd.downloaded_installer_path {
                        if ui.add(theme::primary_button("Installer maintenant")).clicked() {
                            state.push_action(UiAction::LaunchDownloadedInstaller(path));
                        }
                    } else if ui
                        .add_enabled(
                            online && !state.app_update_busy,
                            theme::primary_button("Télécharger & vérifier (SHA-256)"),
                        )
                        .clicked()
                    {
                        state.push_action(UiAction::DownloadAppUpdate);
                    }
                }
            }
        });
    });

    ui.add_space(12.0);

    // 2. Optional external ClamAV CLI card
    theme::section_card(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("ClamAV complémentaire (CLI externe — GPL)")
                    .size(15.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            theme::status_pill(
                ui,
                if clamav_available {
                    "Détecté"
                } else {
                    "Non détecté"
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
            RichText::new(
                "Appelle clamscan.exe / clamdscan.exe en processus externe s'il est installé sur votre machine.",
            )
            .size(12.0)
            .color(TEXT_SECONDARY),
        );
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            ui.add_enabled_ui(online, |ui| {
                theme::modern_toggle(ui, &mut state.clamav_enabled_draft);
            });
            ui.label(
                RichText::new(if state.clamav_enabled_draft {
                    "Analyse complémentaire ClamAV activée"
                } else {
                    "ClamAV externe désactivé"
                })
                .size(12.5)
                .color(TEXT_PRIMARY),
            );
        });

        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Binaire :").color(TEXT_SECONDARY));
            ui.add(
                egui::TextEdit::singleline(&mut state.clamav_binary_draft)
                    .desired_width(280.0)
                    .hint_text(r"Auto si vide (ex: C:\Program Files\ClamAV\clamscan.exe)"),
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

    ui.add_space(12.0);

    // 3. Privacy & Licenses card
    theme::section_card(ui, |ui| {
        ui.label(
            RichText::new(format!(
                "Confidentialité & Licences — {} v{}",
                APP_NAME, APP_VERSION
            ))
            .size(15.0)
            .strong()
            .color(TEXT_PRIMARY),
        );
        ui.add_space(6.0);

        let bullets = [
            "100 % hors ligne par défaut : SHA-256, YARA-X, heuristiques PE, entropie et comportements exécutés localement.",
            "Zéro télémétrie, zéro compte utilisateur, zéro serveur distant requis.",
            "Clé API IA facultative chiffrée via Windows DPAPI ; consentement JSON obligatoire pour toute API distante.",
            "Quarantaine locale AES-256-GCM avec restauration à l'origine et suppression après double confirmation.",
            "Licences : MIT (cœur & UI), BSD-3-Clause (YARA-X), CC0-1.0 (MalwareBazaar), GPL (ClamAV CLI externe optionnel).",
        ];

        for item in bullets {
            ui.label(RichText::new(format!("• {}", item)).size(12.0).color(TEXT_SECONDARY));
        }

        ui.add_space(8.0);
        theme::tinted_card_frame(
            Color32::from_rgb(0x13, 0x1B, 0x29),
            theme::BORDER_SUBTLE,
        )
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new(HONEST_LIMITATIONS_FR)
                    .size(11.5)
                    .color(TEXT_MUTED),
            );
        });
    });
}
