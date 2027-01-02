use crate::state::{AppState, UiAction};
use crate::theme::{
    self, ACCENT_CYAN_SOFT, DANGER_RED, DANGER_SOFT, PRIMARY_SKY, SUCCESS_GREEN, SUCCESS_SOFT,
    TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY, WARNING_AMBER,
};
use cybershield_common::models::{AiProvider, ProtectionModule};
use cybershield_common::sanitize::is_loopback_endpoint;
use egui::{CornerRadius, Frame, Margin, RichText, Stroke, Ui};

pub fn show(ui: &mut Ui, state: &mut AppState) {
    theme::section_header(
        ui,
        "Assistant IA (facultatif)",
        "Explication pédagogique des alertes via un modèle local (Ollama / LM Studio) ou une API compatible OpenAI",
    );

    let online = state.service_online;
    let ai_enabled = state.is_ai_enabled();

    // 1. Concise disclaimer banner
    theme::tinted_card_frame(ACCENT_CYAN_SOFT, PRIMARY_SKY).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            theme::status_pill(ui, "Optionnel & cloisonné", PRIMARY_SKY);
            ui.label(
                RichText::new(
                    "Désactivé par défaut. L'IA explique les alertes en mots simples mais ne peut jamais supprimer un fichier, exécuter une commande ni modifier le verdict du moteur.",
                )
                .size(12.0)
                .color(TEXT_PRIMARY),
            );
        });
    });

    ui.add_space(12.0);

    // 2. Activation + Provider Configuration card
    theme::section_card(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("Activer l'Assistant IA")
                    .size(15.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            let toggle = theme::toggle_switch(ui, ai_enabled, PRIMARY_SKY, online);
            if toggle.clicked() {
                state.push_action(UiAction::ToggleModule {
                    module: ProtectionModule::Ai,
                    enabled: !ai_enabled,
                });
            }
            theme::status_pill(
                ui,
                if ai_enabled {
                    "Activé"
                } else {
                    "Désactivé"
                },
                if ai_enabled { SUCCESS_GREEN } else { TEXT_SECONDARY },
            );

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if state.ai_busy {
                    ui.spinner();
                    ui.label(
                        RichText::new("Communication IA...")
                            .size(12.0)
                            .color(PRIMARY_SKY),
                    );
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
                let selected = state.ai_draft.provider == prov;
                if ui.selectable_label(selected, prov.label_fr()).clicked() {
                    let prev_default = state.ai_draft.provider.default_url();
                    state.ai_draft.provider = prov;
                    if state.ai_draft.endpoint_url.trim().is_empty()
                        || state.ai_draft.endpoint_url == prev_default
                    {
                        state.ai_draft.endpoint_url = prov.default_url().to_string();
                    }
                    state.ai_config_dirty = true;
                }
            }
        });

        ui.add_space(8.0);

        // Endpoint URL + Local/Remote pill
        let is_local = is_loopback_endpoint(&state.ai_draft.endpoint_url);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Serveur :").color(TEXT_PRIMARY));
            let resp = ui.add(
                egui::TextEdit::singleline(&mut state.ai_draft.endpoint_url)
                    .desired_width(280.0)
                    .hint_text("http://127.0.0.1:11434"),
            );
            if resp.changed() {
                state.ai_config_dirty = true;
            }
            if is_local {
                theme::status_pill(ui, "Local (privé)", SUCCESS_GREEN);
            } else {
                theme::status_pill(ui, "API distante (accord requis)", WARNING_AMBER);
            }
        });

        if !is_local {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if theme::modern_toggle(ui, &mut state.ai_draft.allow_remote_api).clicked() {
                    state.ai_config_dirty = true;
                }
                ui.label(
                    RichText::new(
                        "Autoriser cette API distante (aperçu JSON et accord explicite avant chaque envoi)",
                    )
                    .size(12.0)
                    .color(TEXT_SECONDARY),
                );
            });
        }

        ui.add_space(8.0);

        // API Key (DPAPI protected)
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Clé API :").color(TEXT_PRIMARY));
            ui.add(
                egui::TextEdit::singleline(&mut state.ai_api_key_input)
                    .password(true)
                    .desired_width(230.0)
                    .hint_text("Optionnel en local"),
            );
            if state.ai_draft.has_api_key {
                theme::status_pill(ui, "Chiffrée DPAPI", SUCCESS_GREEN);
                if ui
                    .add_enabled(online, theme::danger_button("Effacer"))
                    .clicked()
                {
                    state.push_action(UiAction::SaveAiConfig {
                        new_api_key_plain: None,
                        clear_api_key: true,
                    });
                }
            } else {
                theme::status_pill(ui, "Aucune clé", TEXT_SECONDARY);
            }
        });

        ui.add_space(8.0);

        // Model selection + timeout
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Modèle :").color(TEXT_PRIMARY));
            let model_edit = ui.add(
                egui::TextEdit::singleline(&mut state.ai_draft.model)
                    .desired_width(200.0)
                    .hint_text("llama3.2, mistral, gpt-4o-mini"),
            );
            if model_edit.changed() {
                state.ai_config_dirty = true;
            }

            if !state.ai_models.is_empty() {
                egui::ComboBox::from_id_salt("ai_models_combo")
                    .selected_text("Modèles détectés")
                    .width(175.0)
                    .show_ui(ui, |ui| {
                        for m in &state.ai_models {
                            if ui
                                .selectable_label(state.ai_draft.model == *m, m)
                                .clicked()
                            {
                                state.ai_draft.model = m.clone();
                                state.ai_config_dirty = true;
                            }
                        }
                    });
            }

            ui.label(RichText::new("Délai :").color(TEXT_SECONDARY));
            if ui
                .add(
                    egui::DragValue::new(&mut state.ai_draft.timeout_secs)
                        .range(3..=120)
                        .suffix(" s"),
                )
                .changed()
            {
                state.ai_config_dirty = true;
            }
        });

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if theme::modern_toggle(ui, &mut state.ai_draft.technical_metadata_only).clicked() {
                state.ai_config_dirty = true;
            }
            ui.label(
                RichText::new(
                    "Métadonnées techniques uniquement (SHA-256, règles, chemin <USER> masqué — jamais le fichier entier)",
                )
                .size(12.0)
                .color(TEXT_SECONDARY),
            );
        });

        ui.add_space(10.0);

        // Action buttons
        let api_key_override = if state.ai_api_key_input.trim().is_empty() {
            None
        } else {
            Some(state.ai_api_key_input.trim().to_string())
        };

        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    online && !state.ai_busy,
                    theme::secondary_button("Détecter locaux"),
                )
                .on_hover_text("Recherche Ollama (11434) et LM Studio (1234) sur 127.0.0.1")
                .clicked()
            {
                state.push_action(UiAction::DetectLocalAiServers);
            }

            if ui
                .add_enabled(
                    online && !state.ai_busy,
                    theme::secondary_button("Lister modèles"),
                )
                .clicked()
            {
                state.push_action(UiAction::ListAiModels {
                    provider: state.ai_draft.provider,
                    endpoint_url: state.ai_draft.endpoint_url.clone(),
                    api_key_override: api_key_override.clone(),
                });
            }

            if ui
                .add_enabled(online && !state.ai_busy, theme::secondary_button("Tester"))
                .clicked()
            {
                state.push_action(UiAction::TestAiConnection {
                    provider: state.ai_draft.provider,
                    endpoint_url: state.ai_draft.endpoint_url.clone(),
                    model: state.ai_draft.model.clone(),
                    api_key_override: api_key_override.clone(),
                });
            }

            if ui
                .add_enabled(online, theme::primary_button("Enregistrer (Admin)"))
                .clicked()
            {
                let key_to_save = api_key_override.clone();
                state.push_action(UiAction::SaveAiConfig {
                    new_api_key_plain: key_to_save,
                    clear_api_key: false,
                });
            }
        });

        // Detected local servers
        if !state.ai_detected_servers.is_empty() {
            ui.add_space(10.0);
            ui.label(
                RichText::new("Serveurs locaux détectés")
                    .size(12.5)
                    .strong()
                    .color(SUCCESS_GREEN),
            );
            let detected = state.ai_detected_servers.clone();
            for srv in detected {
                theme::elevated_card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        theme::status_pill(ui, srv.provider.label_fr(), SUCCESS_GREEN);
                        ui.label(RichText::new(&srv.name).strong().color(TEXT_PRIMARY));
                        ui.label(
                            RichText::new(&srv.endpoint_url)
                                .monospace()
                                .size(11.5)
                                .color(PRIMARY_SKY),
                        );
                        ui.label(
                            RichText::new(format!("{} modèle(s)", srv.models.len()))
                                .size(11.5)
                                .color(TEXT_MUTED),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.add(theme::primary_button("Utiliser")).clicked() {
                                state.ai_draft.provider = srv.provider;
                                state.ai_draft.endpoint_url = srv.endpoint_url.clone();
                                if let Some(first_model) = srv.models.first() {
                                    state.ai_draft.model = first_model.clone();
                                }
                                state.ai_models = srv.models.clone();
                                state.ai_config_dirty = true;
                            }
                        });
                    });
                });
                ui.add_space(4.0);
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
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    theme::status_pill(
                        ui,
                        if res.ok { "Connexion réussie" } else { "Échec" },
                        col,
                    );
                    ui.label(
                        RichText::new(format!("{} ms", res.latency_ms))
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.label(RichText::new(&res.message).size(12.0).color(TEXT_PRIMARY));
                });
                if !res.models_found.is_empty() {
                    ui.label(
                        RichText::new(format!("Modèles : {}", res.models_found.join(", ")))
                            .size(11.5)
                            .color(TEXT_SECONDARY),
                    );
                }
            });
        }
    });

    ui.add_space(12.0);

    // 3. Threat explanation panel
    theme::section_card(ui, |ui| {
        ui.label(
            RichText::new("Explication pédagogique d'une alerte")
                .size(15.0)
                .strong()
                .color(TEXT_PRIMARY),
        );
        ui.label(
            RichText::new(
                "Sélectionnez une détection récente pour obtenir un résumé compréhensible.",
            )
            .size(12.0)
            .color(TEXT_SECONDARY),
        );
        ui.add_space(8.0);

        let threats = state.scan_progress.threats.clone();
        if !threats.is_empty() {
            ui.horizontal_wrapped(|ui| {
                let selected_label = state
                    .ai_selected_threat
                    .as_ref()
                    .map(|t| {
                        format!(
                            "{} ({})",
                            t.threat_name,
                            theme::truncate_middle(&t.file_path, 30)
                        )
                    })
                    .unwrap_or_else(|| "Choisir une menace...".to_string());

                egui::ComboBox::from_id_salt("ai_threat_selector")
                    .selected_text(selected_label)
                    .width(320.0)
                    .show_ui(ui, |ui| {
                        for t in &threats {
                            let is_sel = state
                                .ai_selected_threat
                                .as_ref()
                                .map(|s| s.id == t.id)
                                .unwrap_or(false);
                            let txt = format!(
                                "{} — {}",
                                t.threat_name,
                                theme::truncate_middle(&t.file_path, 34)
                            );
                            if ui.selectable_label(is_sel, txt).clicked() {
                                state.ai_selected_threat = Some(t.clone());
                            }
                        }
                    });

                let can_explain =
                    online && ai_enabled && !state.ai_busy && state.ai_selected_threat.is_some();
                if ui
                    .add_enabled(can_explain, theme::primary_button("Expliquer"))
                    .on_disabled_hover_text(
                        "Activez l'Assistant IA et sélectionnez une menace.",
                    )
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
                .fill(theme::BG_ELEVATED)
                .stroke(Stroke::new(1.0_f32, PRIMARY_SKY))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::same(14))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        theme::status_pill(
                            ui,
                            if expl.engine_verdict_preserved {
                                "Verdict moteur conservé"
                            } else {
                                "Conseil informatif"
                            },
                            SUCCESS_GREEN,
                        );
                        theme::status_pill(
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
                                .size(11.0)
                                .color(TEXT_MUTED),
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
                RichText::new(
                    "Aucune explication générée. Cliquez sur « Expliquer (IA) » depuis l'onglet Analyses ou sélectionnez une détection ci-dessus.",
                )
                .size(12.0)
                .color(TEXT_MUTED),
            );
        }
    });
}

fn explanation_block(ui: &mut Ui, title: &str, body: &str) {
    ui.label(RichText::new(title).size(12.5).strong().color(PRIMARY_SKY));
    ui.label(RichText::new(body).size(12.5).color(TEXT_PRIMARY));
}
