//! Renders the preferences dialog and its update controls.

use super::{App, Effect, KeyEditor, Next, Prompt, Screen, accent, muted};
use egui::RichText;
use passwords_keeper::{i18n, settings::Language};

impl App {
    pub(super) fn settings(&mut self, ctx: &egui::Context) {
        let before = serde_json::to_string(&self.prefs).unwrap_or_default();
        let mut open = self.settings_open;
        let mut dismiss = !self.licenses_open
            && self.key_editor.is_none()
            && self.prompt.is_none()
            && ctx.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
        let language = self.prefs.language;
        let t = |key: &str| i18n::text(language, key).to_string();
        // Reserve the styled title bar, window margins, and a fixed close footer.
        let height = (ctx.content_rect().height() - 240.).clamp(140., 560.);
        let content = ctx.content_rect();
        let origin = content.min
            + egui::vec2(
                ((content.width() - 604.) / 2.).max(0.),
                ((content.height() - height - 160.) / 2.).max(0.),
            );
        let response = egui::Window::new(t("settings"))
            .id(egui::Id::new("settings_window"))
            .open(&mut open)
            .resizable(false)
            .collapsible(false)
            .default_pos(origin)
            .fixed_size(egui::vec2(560., height + 40.))
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .max_height(height)
                    .min_scrolled_height(height)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 5.;
                        ui.heading(RichText::new(t("appearance")).size(21.));
                        ui.horizontal(|ui| {
                            for (dark, key) in [(false, "light"), (true, "dark")] {
                                let response =
                                    ui.selectable_value(&mut self.prefs.dark, dark, t(key));
                                #[cfg(test)]
                                ctx.data_mut(|data| {
                                    data.insert_temp(egui::Id::new(key), response.rect)
                                });
                                #[cfg(not(test))]
                                let _ = response;
                            }
                        });
                        egui::ComboBox::from_label(t("language"))
                            .selected_text(self.prefs.language.name())
                            .show_ui(ui, |ui| {
                                for value in Language::ALL {
                                    ui.selectable_value(
                                        &mut self.prefs.language,
                                        value,
                                        value.name(),
                                    );
                                }
                            });
                        ui.checkbox(&mut self.prefs.reduced_motion, t("reduced_motion"));
                        for (enabled, key) in [
                            (&mut self.prefs.show_splash_on_launch, "splash_on_launch"),
                            (&mut self.prefs.show_splash_from_tray, "splash_from_tray"),
                        ] {
                            let response = ui.checkbox(enabled, t(key));
                            #[cfg(test)]
                            ctx.data_mut(|data| {
                                data.insert_temp(egui::Id::new(key), response.rect);
                            });
                            #[cfg(not(test))]
                            let _ = response;
                        }
                        ui.add_space(14.);
                        ui.heading(RichText::new(t("security")).size(21.));
                        ui.add(
                            egui::Slider::new(&mut self.prefs.idle_minutes, 1..=60).text(t("idle")),
                        );
                        ui.add(
                            egui::Slider::new(&mut self.prefs.clipboard_seconds, 5..=120)
                                .text(t("clipboard")),
                        );
                        ui.label(t("session_lock"));
                        if self.screen == Screen::Workspace {
                            ui.add_space(10.);
                            if ui
                                .add_enabled(
                                    !self.busy && !self.draft_dirty,
                                    egui::Button::new(t("change_key")),
                                )
                                .clicked()
                            {
                                self.key_editor = Some(KeyEditor::default());
                            }
                            if self.draft_dirty {
                                ui.label(RichText::new(t("apply_before_key")).small());
                            }
                        }
                        ui.add_space(14.);
                        ui.heading(RichText::new(t("updates")).size(21.));
                        ui.horizontal_wrapped(|ui| {
                            ui.label(format!("{} {}", t("installed"), passwords_keeper::VERSION));
                            if ui
                                .add_enabled(
                                    !self.checking,
                                    egui::Button::new(t(if self.checking {
                                        "checking"
                                    } else {
                                        "check_updates"
                                    })),
                                )
                                .clicked()
                            {
                                self.checking = true;
                                self.effects.push(Effect::CheckUpdates(false));
                            }
                        });
                        ui.checkbox(&mut self.prefs.startup_updates, t("startup"));
                        if let Some(status) = self.update_status {
                            ui.label(t(status));
                        }
                        if let Some(update) = &self.update {
                            ui.label(format!("v{}", update.version));
                            if self.staged.is_none()
                                && ui
                                    .add_enabled(
                                        !self.downloading,
                                        egui::Button::new(t("install"))
                                            .fill(accent(self.prefs.dark)),
                                    )
                                    .clicked()
                            {
                                self.downloading = true;
                                self.effects.push(Effect::Download(update.clone()));
                            }
                        }
                        if self.downloading {
                            ui.add(
                                egui::ProgressBar::new(self.progress as f32 / 100.)
                                    .text(t("downloading")),
                            );
                        }
                        if self.staged.is_some() && ui.button(t("restart")).clicked() {
                            if self.draft_dirty || self.catalog.dirty {
                                self.prompt = Some(Prompt::Draft(Next::Install));
                            } else if self.locked_unsaved {
                                self.prompt = Some(Prompt::LockedQuit);
                            } else {
                                self.navigate(Next::Install, ctx);
                            }
                        }
                        ui.label(
                            RichText::new(t("update_privacy"))
                                .small()
                                .color(muted(self.prefs.dark)),
                        );
                        ui.add_space(22.);
                        ui.collapsing(t("compatibility"), |ui| {
                            ui.label(t("format_limits"));
                            ui.add_space(8.);
                            ui.label(RichText::new(t("kdf_limits")).small());
                        });
                        ui.add_space(14.);
                        ui.label(
                            RichText::new(t("memory_note"))
                                .small()
                                .color(muted(self.prefs.dark)),
                        );
                        ui.add_space(14.);
                        ui.label("GPLv3 · RustCrypto · keepass-rs · egui");
                        if ui.button(t("licenses")).clicked() {
                            self.licenses_open = true;
                        }
                    });
                ui.separator();
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let close = ui.button(t("close_settings"));
                    #[cfg(test)]
                    ctx.data_mut(|data| {
                        data.insert_temp(egui::Id::new("test_settings_close"), close.rect)
                    });
                    dismiss |= close.clicked();
                });
            });
        #[cfg(test)]
        if let Some(response) = &response {
            ctx.data_mut(|data| {
                data.insert_temp(
                    egui::Id::new("test_settings_window"),
                    response.response.rect,
                )
            });
        }
        #[cfg(not(test))]
        let _ = response;
        if !open || dismiss {
            self.settings_open = false;
            ctx.request_repaint();
        }
        if before != serde_json::to_string(&self.prefs).unwrap_or_default() {
            self.effects
                .push(Effect::SavePreferences(self.prefs.clone()));
        }
    }
}
