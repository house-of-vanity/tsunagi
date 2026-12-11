//! Quiet, content-sized controls shared by desktop and phone chat screens.
use super::*;
use egui::{Align, Layout};
use tsunagi_ai::conversation::{Message, TurnStats};

fn elapsed(ui: &egui::Ui, message: &Message, active: bool) -> u64 {
    let ms = message.stats.as_ref().map_or(0, |s| s.elapsed_ms);
    if !active {
        return ms;
    }
    let now = ui.input(|i| i.time);
    let key = egui::Id::new(("response-elapsed", &message.id));
    let since = ui.data_mut(|d| {
        let mark = d
            .get_temp::<(u64, f64)>(key)
            .filter(|(old, _)| *old == ms)
            .unwrap_or((ms, now));
        d.insert_temp(key, mark);
        mark.1
    });
    ui.ctx().request_repaint_after_secs(0.25);
    ms.saturating_add(((now - since).max(0.) * 1000.) as u64)
}
fn count(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{:.1}m", n as f64 / 1_000_000.)
    } else if n >= 1000 {
        format!("{:.1}k", n as f64 / 1000.)
    } else {
        n.to_string()
    }
}
fn summary(stats: &TurnStats, ms: u64) -> String {
    let tokens = match (stats.input_tokens, stats.output_tokens) {
        (Some(input), Some(output)) => format!("{} tok · ", count(input.saturating_add(output))),
        (None, Some(output)) => format!("{} out · ", count(output)),
        (Some(input), None) => format!("{} in · ", count(input)),
        (None, None) => String::new(),
    };
    format!("{tokens}{:.1}s", ms as f64 / 1000.)
}
fn measurements(ui: &mut egui::Ui, message: &Message, active: bool) {
    let Some(stats) = &message.stats else { return };
    let ms = elapsed(ui, message, active);
    egui::menu::menu_custom_button(
        ui,
        egui::Button::new(RichText::new(summary(stats, ms)).size(11.).weak())
            .frame(false)
            .truncate(),
        |ui| {
            ui.set_max_width(280.);
            ui.strong("Response details");
            let value = |n: Option<u64>| n.map_or_else(|| "Not reported".into(), |n| n.to_string());
            egui::Grid::new(("turn-measurements", &message.id))
                .spacing([14., 4.])
                .show(ui, |ui| {
                    for (label, text) in [
                        ("Input tokens", value(stats.input_tokens)),
                        ("Output tokens", value(stats.output_tokens)),
                        ("Response time", format!("{:.1} s", ms as f64 / 1000.)),
                        (
                            "First text",
                            stats.first_text_ms.map_or_else(
                                || "Not reported".into(),
                                |n| format!("{:.1} s", n as f64 / 1000.),
                            ),
                        ),
                    ] {
                        ui.weak(label);
                        ui.label(text);
                        ui.end_row();
                    }
                });
            if !message.provider.is_empty() {
                ui.weak(icons::name(&message.provider));
            }
            if let Some(model) = message.model.splitn(3, '/').nth(2).filter(|m| *m != "auto") {
                ui.add(egui::Label::new(RichText::new(model).small()).wrap());
            }
        },
    )
    .response
    .on_hover_text("Response time and backend-reported tokens · click for details");
}

pub(super) fn response_header(ui: &mut egui::Ui, message: &Message, provider: &str, active: bool) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.;
        ui.spacing_mut().interact_size.y = 18.;
        ui.label(RichText::new("Airs").size(13.).strong());
        icons::show(ui, provider, 13.);
        measurements(ui, message, active);
    });
}

impl Chat {
    pub(super) fn composer_toolbar(&mut self, ui: &mut egui::Ui, selected: Option<&Choice>) {
        let available = ui.available_width();
        let last = self
            .s
            .page
            .messages
            .iter()
            .rev()
            .find(|m| {
                m.role == "assistant"
                    && m.stats.is_some()
                    && (!self.s.page.busy || self.s.page.token.as_deref() == Some(&m.id))
            })
            .filter(|_| self.s.end.is_none());
        let active = self.s.page.busy && !self.s.page.waiting;
        let metric_width = last
            .and_then(|m| {
                m.stats.as_ref().map(|s| {
                    let text = summary(s, elapsed(ui, m, active));
                    ui.fonts(|f| {
                        f.layout_no_wrap(
                            text,
                            egui::FontId::proportional(11.),
                            ui.visuals().text_color(),
                        )
                    })
                    .size()
                    .x + 12.
                })
            })
            .unwrap_or(0.);
        let wide = available >= 600.;
        let status_width = if wide { 70. } else { 14. };
        let label = selected.map_or_else(
            || {
                self.s
                    .route
                    .splitn(3, '/')
                    .nth(2)
                    .filter(|m| !m.is_empty() && *m != "auto")
                    .unwrap_or("Choose model")
                    .to_owned()
            },
            |c| {
                self.s
                    .route
                    .strip_prefix(&prefix(c))
                    .filter(|m| !m.is_empty() && *m != "auto")
                    .unwrap_or(&c.label)
                    .to_owned()
            },
        );
        let natural =
            ui.fonts(|f| {
                f.layout_no_wrap(
                    label.clone(),
                    egui::FontId::proportional(12.),
                    ui.visuals().text_color(),
                )
            })
            .size()
            .x + 20.;
        let model_width = natural
            .min(260.)
            .min((available - metric_width - status_width - 40.).max(60.));
        let mut choice = None;
        ui.horizontal(|ui| {
            ui.spacing_mut().interact_size.y = 24.;
            ui.spacing_mut().item_spacing.x = 6.;
            ui.visuals_mut().button_frame = false;
            if let Some(c) = selected {
                icons::show(ui, &c.provider, 14.);
            }
            ui.allocate_ui_with_layout(
                egui::vec2(model_width, 24.),
                Layout::left_to_right(Align::Center),
                |ui| {
                    egui::menu::menu_custom_button(
                        ui,
                        egui::Button::new(
                            RichText::new(format!("{label} {}", icon::CARET_DOWN)).size(12.),
                        )
                        .frame(false)
                        .truncate(),
                        |ui| {
                            ui.set_width((ui.ctx().screen_rect().width() - 48.).clamp(180., 340.));
                            if ui.ctx().os() == egui::os::OperatingSystem::Android {
                                ui.spacing_mut().interact_size.y = 34.;
                            }
                            egui::ScrollArea::vertical()
                                .max_height(280.)
                                .show(ui, |ui| {
                                    if self.s.choices.is_empty() {
                                        ui.weak("No providers available");
                                    }
                                    for c in &self.s.choices {
                                        ui.horizontal(|ui| {
                                            icons::show(ui, &c.provider, 13.);
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(format!(
                                                        "{} · {}",
                                                        c.label, c.host
                                                    ))
                                                    .small()
                                                    .weak(),
                                                )
                                                .truncate(),
                                            );
                                        });
                                        if c.models.is_empty() {
                                            ui.weak("No text models");
                                        }
                                        for m in &c.models {
                                            let route = format!("{}{m}", prefix(c));
                                            let text = if m == "auto" { &c.label } else { m };
                                            if ui
                                                .add_enabled(
                                                    c.online,
                                                    egui::Button::new(text)
                                                        .frame(false)
                                                        .selected(route == self.s.route)
                                                        .truncate(),
                                                )
                                                .on_hover_text(format!(
                                                    "{text}\n{} · {}",
                                                    c.host,
                                                    if c.online { "Online" } else { "Offline" }
                                                ))
                                                .clicked()
                                            {
                                                choice = Some(route);
                                                ui.close_menu();
                                            }
                                        }
                                        ui.add_space(3.);
                                    }
                                });
                        },
                    )
                    .response
                    .on_hover_text(selected.map_or_else(
                        || label.clone(),
                        |c| format!("{label}\n{} · {}", icons::name(&c.provider), c.host),
                    ));
                },
            );
            if available > 700.
                && let Some(c) = selected
            {
                ui.add_sized(
                    [100., 24.],
                    egui::Label::new(RichText::new(&c.host).size(11.).weak()).truncate(),
                );
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let hint = self.route_hint();
                let (status, color) = if !self.s.connected {
                    ("Offline", ui.visuals().error_fg_color)
                } else if self.s.page.waiting {
                    ("Waiting", ui.visuals().warn_fg_color)
                } else if self.s.flight.is_some() {
                    ("Sending", ui.visuals().hyperlink_color)
                } else if self.s.page.busy {
                    (
                        if self.s.page.drawing {
                            "Drawing"
                        } else if self.s.page.codex_activity
                            == Some(tsunagi_ai::conversation::CodexActivity::Thinking)
                        {
                            "Thinking"
                        } else {
                            "Working"
                        },
                        ui.visuals().hyperlink_color,
                    )
                } else if hint.is_some() || selected.is_none_or(|c| !c.online) {
                    ("Waiting", ui.visuals().warn_fg_color)
                } else {
                    ("Ready", ui.visuals().weak_text_color())
                };
                let (rect, response) =
                    ui.allocate_exact_size(egui::vec2(status_width, 24.), egui::Sense::hover());
                ui.painter()
                    .circle_filled(rect.left_center() + egui::vec2(5., 0.), 2.5, color);
                if wide {
                    ui.painter().text(
                        rect.left_center() + egui::vec2(14., 0.),
                        egui::Align2::LEFT_CENTER,
                        status,
                        egui::FontId::proportional(11.),
                        ui.visuals().weak_text_color(),
                    );
                }
                crate::widgets::hint(response, &hint.unwrap_or_else(|| status.into()));
                if let Some(last) = last {
                    measurements(ui, last, active);
                }
            });
        });
        if let Some(route) = choice {
            self.s.manual = true;
            self.s.route = route;
        }
    }
}
