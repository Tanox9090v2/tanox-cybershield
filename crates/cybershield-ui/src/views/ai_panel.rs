use crate::state::{AppState, UiAction};
use crate::theme::{
    self, ACCENT_CYAN, ACCENT_CYAN_SOFT, BG_CARD_ALT, BORDER_SUBTLE, DANGER_RED, DANGER_SOFT,
    SUCCESS_GREEN, SUCCESS_SOFT, TEXT_PRIMARY, TEXT_SECONDARY, WARNING_AMBER,
};
use cybershield_common::models::{AiProvider, ProtectionModule};
use cybershield_common::sanitize::is_loopback_endpoint;
use egui::{CornerRadius, Frame, Margin, RichText, Stroke, Ui};

pub fn show(ui: &mut Ui, state: &mut AppState) {
    theme::section_header(
        ui,
        "Assistant IA (100 % facultatif)",
        "Explication pédagogique des alertes via un modèle local (Ollama / LM Studio) ou une API compatible OpenAI de votre choix",
    );

    let online = state.service_online;
    let ai_enabled = state.is_ai_enabled();

    // 1. Explicit honest disclaimer banner
    theme::tinted_card_frame(ACCENT_CYAN_SOFT, ACCENT_CYAN).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            theme::status_badge(ui, "Optionnel & cloisonné", ACCENT_CYAN);
            ui.label(
                RichText::new(
                    "L'IA est 100 % facultative et désactivée par défaut. Sans elle, toutes les protections fonctionnent à l'identique. Elle explique les alertes en mots simples mais ne peut jamais supprimer un fichier, exécuter une commande, modifier un réglage ni déclarer sain un fichier jugé dangereux par le moteur.",
                )
                .size(12.5)
                .color(TEXT_PRIMARY),
            );
        });
    });

    ui.add_space(10.0);

    // 2. Activation + Provider Configuration card
    theme::card_frame().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("Activer l'Assistant IA")
                    .size(15.5)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(8.0);
            let toggle = theme::toggle_switch(ui, ai_enabled, ACCENT_CYAN, online);
            if toggle.clicked() {
                state.push_action(UiAction::ToggleModule {
                    module: ProtectionModule::Ai,
                    enabled: !ai_enabled,
                });
            }
            theme::status_badge(
                ui,
                if ai_enabled {
                    "Activé"
                } else {
                    "Désactivé (défaut)"
                },
                if ai_enabled { SUCCESS_GREEN } else { TEXT_SECONDARY },
            );

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if state.ai_busy {
                    ui.spinner();
                    ui.label(RichText::new("Communication IA...").size(12.0).color(ACCENT_CYAN));
                }
            });
        });

        ui.add_space(10.0);
        ui.separator();
        ui.add_space(8.0);

        // Provider selector
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Fournisseur :").strong().color(TEXT_PRIMARY));
            for prov in [
                AiProvider::Ollama,
                AiProvider::LmStudio,
                AiProvider::OpenAiCompatible,
            ] {
                let selected = state.config.ai.provider == prov;
                if ui.selectable_label(selected, prov.label_fr()).clicked() {
                    let prev_default = state.config.ai.provider.default_url();
                    state.config.ai.provider = prov;
                    if state.config.ai.endpoint_url.trim().is_empty()
                        || state.config.ai.endpoint_url == prev_default
                    {
                        state.config.ai.endpoint_url = prov.default_url().to_string();
                    }
                    state.ai_config_dirty = true;
                }
            }
        });

        ui.add_space(8.0);

        // Endpoint URL + Local/Remote indicator
        let is_local = is_loopback_endpoint(&state.config.ai.endpoint_url);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("URL du serveur :").color(TEXT_PRIMARY));
            let resp = ui.add(
                egui::TextEdit::singleline(&mut state.config.ai.endpoint_url)
                    .desired_width(340.0)
                    .hint_text("http://127.0.0.1:11434"),
            );
            if resp.changed() {
                state.ai_config_dirty = true;
            }
            if is_local {
                theme::status_badge(ui, "Local (127.0.0.1 / privé)", SUCCESS_GREEN);
            } else {
                theme::status_badge(ui, "API distante (consentement requis)", WARNING_AMBER);
            }
        });

        if !is_local {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if ui
                    .checkbox(
                        &mut state.config.ai.allow_remote_api,
                        "Autoriser l'utilisation de cette API distante (une fenêtre d'aperçu JSON et d'accord explicite sera affichée avant chaque envoi)",
                    )
                    .changed()
                {
                    state.ai_config_dirty = true;
                }
            });
        }

        ui.add_space(8.0);

        // API Key (DPAPI protected)
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Clé API (facultative pour local) :").color(TEXT_PRIMARY));
            ui.add(
                egui::TextEdit::singleline(&mut state.ai_api_key_input)
                    .password(true)
                    .desired_width(260.0)
                    .hint_text("Laisser vide pour Ollama / LM Studio local"),
            );
            if state.config.ai.has_api_key {
                theme::status_badge(ui, "Clé enregistrée (chiffrée DPAPI)", SUCCESS_GREEN);
                if ui
                    .add_enabled(online, theme::danger_button("Effacer la clé"))
                    .clicked()
                {
                    state.ai_api_key_input.clear();
                    state.push_action(UiAction::SaveAiConfig {
                        new_api_key_plain: None,
                        clear_api_key: true,
                    });
                }
            } else {
                theme::status_badge(ui, "Aucune clé enregistrée", TEXT_SECONDARY);
            }
        });

        ui.add_space(8.0);

        // Model selection + timeout + privacy metadata toggle
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Modèle :").color(TEXT_PRIMARY));
            let model_edit = ui.add(
                egui::TextEdit::singleline(&mut state.config.ai.model)
                    .desired_width(230.0)
                    .hint_text("ex: llama3.2, mistral, gpt-4o-mini"),
            );
            if model_edit.changed() {
                state.ai_config_dirty = true;
            }

            if !state.ai_models.is_empty() {
                egui::ComboBox::from_id_salt("ai_models_combo")
                    .selected_text("Choisir un modèle détecté")
                    .width(210.0)
                    .show_ui(ui, |ui| {
                        for m in &state.ai_models {
                            if ui
                                .selectable_label(state.config.ai.model == *m, m)
                                .clicked()
                            {
                                state.config.ai.model = m.clone();
                                state.ai_config_dirty = true;
                            }
                        }
                    });
            }

            ui.label(RichText::new("Délai max :").color(TEXT_SECONDARY));
            if ui
                .add(
                    egui::DragValue::new(&mut state.config.ai.timeout_secs)
                        .range(3..=120)
                        .suffix(" s"),
                )
                .changed()
            {
                state.ai_config_dirty = true;
            }
        });

        ui.add_space(6.0);
        if ui
            .checkbox(
                &mut state.config.ai.technical_metadata_only,
                "Envoyer uniquement des métadonnées techniques (empreinte SHA-256, règles déclenchées, chemin anonymisé <USER>, jamais le fichier entier)",
            )
            .changed()
        {
            state.ai_config_dirty = true;
        }

        ui.add_space(10.0);

        // Action buttons: Detect local, List models, Test, Save
        let api_key_override = if state.ai_api_key_input.trim().is_empty() {
            None
        } else {
            Some(state.ai_api_key_input.trim().to_string())
        };

        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    online && !state.ai_busy,
                    theme::secondary_button("Détecter les serveurs locaux"),
                )
                .on_hover_text("Recherche Ollama (11434) et LM Studio (1234) sur 127.0.0.1")
                .clicked()
            {
                state.push_action(UiAction::DetectLocalAiServers);
            }

            if ui
                .add_enabled(
                    online && !state.ai_busy,
                    theme::secondary_button("Lister les modèles"),
                )
                .clicked()
            {
                state.push_action(UiAction::ListAiModels {
                    provider: state.config.ai.provider,
                    endpoint_url: state.config.ai.endpoint_url.clone(),
                    api_key_override: api_key_override.clone(),
                });
            }

            if ui
                .add_enabled(online && !state.ai_busy, theme::secondary_button("Tester"))
                .clicked()
            {
                state.push_action(UiAction::TestAiConnection {
                    provider: state.config.ai.provider,
                    endpoint_url: state.config.ai.endpoint_url.clone(),
                    model: state.config.ai.model.clone(),
                    api_key_override: api_key_override.clone(),
                });
            }

            if ui
                .add_enabled(online, theme::primary_button("Enregistrer les réglages IA (Admin)"))
                .clicked()
            {
                let key_to_save = api_key_override.clone();
                state.push_action(UiAction::SaveAiConfig {
                    new_api_key_plain: key_to_save,
                    clear_api_key: false,
                });
            }
        });

        // Detected local servers list
        if !state.ai_detected_servers.is_empty() {
            ui.add_space(10.0);
            ui.label(
                RichText::new("Serveurs IA locaux détectés :")
                    .size(13.0)
                    .strong()
                    .color(SUCCESS_GREEN),
            );
            let detected = state.ai_detected_servers.clone();
            for srv in detected {
                Frame::new()
                    .fill(BG_CARD_ALT)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            theme::status_badge(ui, srv.provider.label_fr(), SUCCESS_GREEN);
                            ui.label(RichText::new(&srv.name).strong().color(TEXT_PRIMARY));
                            ui.label(
                                RichText::new(&srv.endpoint_url)
                                    .monospace()
                                    .size(12.0)
                                    .color(ACCENT_CYAN),
                            );
                            ui.label(
                                RichText::new(format!("{} modèle(s)", srv.models.len()))
                                    .size(12.0)
                                    .color(TEXT_SECONDARY),
                            );
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.add(theme::primary_button("Utiliser")).clicked() {
                                    state.config.ai.provider = srv.provider;
                                    state.config.ai.endpoint_url = srv.endpoint_url.clone();
                                    if let Some(first_model) = srv.models.first() {
                                        state.config.ai.model = first_model.clone();
                                    }
                                    state.ai_models = srv.models.clone();
                                    state.ai_config_dirty = true;
                                }
                            });
                        });
                    });
            }
        }

        // Connection test result
        if let Some(res) = &state.ai_test_result {
            ui.add_space(10.0);
            let (bg, border, col) = if res.ok {
                (SUCCESS_SOFT, SUCCESS_GREEN, SUCCESS_GREEN)
            } else {
                (DANGER_SOFT, DANGER_RED, DANGER_RED)
            };
            theme::tinted_card_frame(bg, border).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    theme::status_badge(
                        ui,
                        if res.ok { "Connexion réussie" } else { "Échec du test" },
                        col,
                    );
                    ui.label(
                        RichText::new(format!("Latence : {} ms", res.latency_ms))
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.label(RichText::new(&res.message).color(TEXT_PRIMARY));
                });
                if !res.models_found.is_empty() {
                    ui.label(
                        RichText::new(format!(
                            "Modèles détectés : {}",
                            res.models_found.join(", ")
                        ))
                        .size(12.0)
                        .color(TEXT_SECONDARY),
                    );
                }
            });
        }
    });

    ui.add_space(12.0);

    // 3. Threat explanation panel (select a recent detection + display structured AI explanation)
    theme::card_frame().show(ui, |ui| {
        ui.label(
            RichText::new("Explication pédagogique d'une alerte")
                .size(15.5)
                .strong()
                .color(TEXT_PRIMARY),
        );
        ui.label(
            RichText::new("Sélectionnez une détection récente pour obtenir un résumé compréhensible. Si l'URL est distante, l'aperçu exact JSON envoyé vous sera présenté pour validation préalable.")
                .size(12.5)
                .color(TEXT_SECONDARY),
        );
        ui.add_space(8.0);

        let threats = state.scan_progress.threats.clone();
        if !threats.is_empty() {
            ui.horizontal_wrapped(|ui| {
                let selected_label = state
                    .ai_selected_threat
                    .as_ref()
                    .map(|t| format!("{} ({})", t.threat_name, theme::truncate_middle(&t.file_path, 35)))
                    .unwrap_or_else(|| "Choisir une menace détectée...".to_string());

                egui::ComboBox::from_id_salt("ai_threat_selector")
                    .selected_text(selected_label)
                    .width(380.0)
                    .show_ui(ui, |ui| {
                        for t in &threats {
                            let is_sel = state
                                .ai_selected_threat
                                .as_ref()
                                .map(|s| s.id == t.id)
                                .unwrap_or(false);
                            let txt = format!("{} — {}", t.threat_name, theme::truncate_middle(&t.file_path, 40));
                            if ui.selectable_label(is_sel, txt).clicked() {
                                state.ai_selected_threat = Some(t.clone());
                            }
                        }
                    });

                let can_explain = online && ai_enabled && !state.ai_busy && state.ai_selected_threat.is_some();
                if ui
                    .add_enabled(can_explain, theme::primary_button("Expliquer cette alerte"))
                    .on_disabled_hover_text("Activez l'Assistant IA et sélectionnez une menace pour demander une explication.")
                    .clicked()
                {
                    if let Some(t) = state.ai_selected_threat.clone() {
                        state.push_action(UiAction::RequestAiExplanation(t));
                    }
                }
            });
            ui.add_space(8.0);
        }

        if let Some(expl) = &state.ai_explanation {
            Frame::new()
                .fill(BG_CARD_ALT)
                .stroke(Stroke::new(1.2_f32, ACCENT_CYAN))
                .corner_radius(CornerRadius::same(12))
                .inner_margin(Margin::same(14))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        theme::status_badge(
                            ui,
                            if expl.engine_verdict_preserved {
                                "Verdict du moteur conservé"
                            } else {
                                "Conseil informatif uniquement"
                            },
                            SUCCESS_GREEN,
                        );
                        theme::status_badge(
                            ui,
                            &format!("Risque : {}", expl.risk_level),
                            WARNING_AMBER,
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                RichText::new(format!(
                                    "{} • {} • {} ms",
                                    expl.provider_used, expl.model_used, expl.latency_ms
                                ))
                                .size(11.5)
                                .color(TEXT_SECONDARY),
                            );
                        });
                    });

                    ui.add_space(8.0);
                    explanation_block(ui, "Résumé simple", &expl.summary_fr);
                    ui.add_space(6.0);
                    explanation_block(ui, "Action conseillée", &expl.recommended_action_fr);
                    ui.add_space(6.0);
                    explanation_block(ui, "Notes techniques", &expl.technical_notes_fr);
                });
        } else {
            ui.label(
                RichText::new("Aucune explication générée pour le moment. Utilisez le bouton « Expliquer avec l'IA » depuis l'onglet Analyses ou sélectionnez une détection ci-dessus.")
                    .size(12.5)
                    .color(TEXT_SECONDARY),
            );
        }
    });
}

fn explanation_block(ui: &mut Ui, title: &str, body: &str) {
    ui.label(RichText::new(title).size(13.0).strong().color(ACCENT_CYAN));
    ui.label(RichText::new(body).size(13.0).color(TEXT_PRIMARY));
}
