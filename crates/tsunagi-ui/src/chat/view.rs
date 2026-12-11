use super::*;
use egui::{Align, Layout};

fn composer_action(
    ui: &mut egui::Ui,
    glyph: &str,
    description: &str,
    enabled: bool,
) -> egui::Response {
    let response = ui
        .add_enabled_ui(enabled, |ui| {
            ui.add_sized(
                [48., 48.],
                egui::Button::new(RichText::new(glyph).size(24.)),
            )
        })
        .inner;
    response.widget_info(|| {
        egui::WidgetInfo::labeled(egui::WidgetType::Button, response.enabled(), description)
    });
    crate::widgets::hint(response, description)
}

fn avatar(
    ui: &mut egui::Ui,
    msg: &tsunagi_ai::conversation::Message,
    provider: &str,
    active: bool,
) {
    let (rect, response) = ui.allocate_exact_size(egui::vec2(65., 22.), egui::Sense::click());
    let accent = ui.visuals().hyperlink_color;
    ui.painter()
        .rect_filled(rect, 5., ui.visuals().faint_bg_color);
    ui.painter().rect_filled(
        egui::Rect::from_min_size(rect.min, egui::vec2(2., rect.height())),
        1.,
        accent,
    );
    ui.painter().text(
        rect.left_center() + egui::vec2(8., 0.),
        egui::Align2::LEFT_CENTER,
        "Airs",
        egui::FontId::new(14., egui::FontFamily::Name("Bold".into())),
        ui.visuals().strong_text_color(),
    );
    let icon_rect = egui::Rect::from_center_size(
        rect.right_center() - egui::vec2(12., 0.),
        egui::vec2(14., 14.),
    );
    icons::paint(ui, provider, icon_rect);
    response.widget_info(|| {
        egui::WidgetInfo::labeled(egui::WidgetType::Button, true, "Airs response statistics")
    });
    let mut details = format!("Airs · {}", icons::name(provider));
    if let Some(model) = msg.model.splitn(3, '/').nth(2).filter(|m| *m != "auto") {
        details.push_str(&format!(" · {model}"));
    }
    if let Some(s) = &msg.stats {
        let mut elapsed = s.elapsed_ms;
        if active {
            let key = response.id.with(("elapsed", &msg.id));
            let now = ui.input(|i| i.time);
            let since = ui.data_mut(|d| {
                let old = d.get_temp::<(u64, f64)>(key);
                let mark = old
                    .filter(|(ms, _)| *ms == elapsed)
                    .unwrap_or((elapsed, now));
                d.insert_temp(key, mark);
                mark.1
            });
            elapsed = elapsed.saturating_add(((now - since) * 1000.) as u64);
            if ui.is_rect_visible(rect) {
                ui.ctx().request_repaint_after_secs(0.25);
            }
        }
        details.push_str(&format!("\nResponse time  {:.1} s", elapsed as f64 / 1000.));
        if let Some(ms) = s.first_text_ms {
            details.push_str(&format!("\nTime to first text  {:.1} s", ms as f64 / 1000.));
        }
        let count = |n: Option<u64>| n.map_or_else(|| "—".into(), |n| n.to_string());
        details.push_str(&format!(
            "\nTokens · input {} · output {}\nResponse characters  {}",
            count(s.input_tokens),
            count(s.output_tokens),
            s.characters
        ));
    } else {
        details.push_str("\nNo measurements for this response");
    }
    crate::widgets::hint(response, &details);
}

pub(super) fn bubble_fill(visuals: &egui::Visuals, user: bool) -> egui::Color32 {
    let base = visuals.panel_fill;
    if user {
        base.lerp_to_gamma(
            visuals.selection.bg_fill.to_opaque(),
            if visuals.dark_mode { 0.52 } else { 0.27 },
        )
    } else {
        base.lerp_to_gamma(visuals.strong_text_color(), 0.055)
    }
}
impl Chat {
    pub(super) fn draw(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("conversation-header")
            .frame(egui::Frame::NONE.inner_margin(egui::Margin::symmetric(6, 2)))
            .show(ctx, |ui| self.tabs(ui));
        self.s.notices.show(ctx);
        egui::TopBottomPanel::bottom("composer")
            .frame(egui::Frame::NONE.inner_margin(8))
            .show(ctx, |ui| {
                egui::Frame::group(ui.style())
                    .fill(ui.visuals().faint_bg_color)
                    .inner_margin(8)
                    .corner_radius(10)
                    .show(ui, |ui| self.composer(ui));
            });
        egui::CentralPanel::default().show(ctx, |ui| {
            if !self.s.connected && self.s.error.is_none() {
                ui.centered_and_justified(|ui| {
                    egui::Frame::NONE.show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label(if self.s.name.is_empty() {
                                "Connecting…".into()
                            } else {
                                format!("Connecting to “{}”…", self.s.name)
                            });
                        });
                    });
                });
            } else {
                self.history(ui);
            }
        });
        if self.s.delete {
            let title = self
                .s
                .rows
                .iter()
                .find(|r| Some(&r.chat) == self.s.active.as_ref())
                .map_or("Chat", |r| r.title.as_str());
            let detail = format!("“{title}” will be deleted from this profile's devices.");
            if let Some(accept) = crate::widgets::confirm_dialog(
                ctx,
                egui::Id::new("delete chat"),
                "Delete chat?",
                &detail,
                "Cancel",
                "Delete",
            ) {
                if accept && let Some(chat) = self.s.active.clone() {
                    self.request(Request::Delete {
                        chat,
                        expected: self.s.page.version,
                    });
                }
                self.s.delete = false;
            }
        }
    }
    pub(super) fn close_tab(&mut self, chat: &ChatRef) {
        self.s.closed_tabs.insert(chat.clone());
        if self.s.active.as_ref() == Some(chat) {
            let index = self
                .s
                .rows
                .iter()
                .position(|r| r.chat == *chat)
                .unwrap_or_default();
            let next = self
                .s
                .rows
                .iter()
                .skip(index + 1)
                .chain(self.s.rows[..index].iter().rev())
                .find(|r| !self.s.closed_tabs.contains(&r.chat))
                .map(|r| r.chat.clone());
            self.open(next);
        }
    }
    fn tabs(&mut self, ui: &mut egui::Ui) {
        ui.spacing_mut().interact_size.y = 28.;
        ui.spacing_mut().button_padding = egui::vec2(6., 2.);
        ui.spacing_mut().item_spacing.x = 3.;
        let mut close = None;
        let mut select = None;
        let mut new_chat = false;
        ui.horizontal(|ui| {
            // Reserve controls before allocating tabs so they remain reachable on phones.
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                self.profile_menu(ui, ui.available_width() > 650.);
                ui.menu_button(icon::DOTS_THREE, |ui| {
                    ui.set_min_width(180.);
                    self.connection_icon(ui);
                    if let Some(row) = self
                        .s
                        .rows
                        .iter()
                        .find(|r| Some(&r.chat) == self.s.active.as_ref())
                    {
                        ui.separator();
                        ui.add_enabled_ui(self.s.page.version > 0, |ui| {
                            if ui.button("Rename chat").clicked() {
                                self.s.rename = Some(row.title.clone());
                                ui.close_menu();
                            }
                            if ui.button("Delete chat…").clicked() {
                                self.s.delete = true;
                                ui.close_menu();
                            }
                        });
                    }
                })
                .response
                .on_hover_text("Chat actions and connection");
                ui.menu_button(icon::MAGNIFYING_GLASS, |ui| {
                    ui.set_width((ui.ctx().screen_rect().width() - 48.).clamp(160., 280.));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.s.search)
                            .hint_text("Search chats")
                            .desired_width(f32::INFINITY),
                    );
                    let query = self.s.search.to_lowercase();
                    egui::ScrollArea::vertical()
                        .max_height(280.)
                        .show(ui, |ui| {
                            for row in self
                                .s
                                .rows
                                .iter()
                                .filter(|r| r.title.to_lowercase().contains(&query))
                            {
                                if ui
                                    .add(
                                        egui::Button::new(&row.title)
                                            .truncate()
                                            .selected(Some(&row.chat) == self.s.active.as_ref()),
                                    )
                                    .clicked()
                                {
                                    select = Some(row.chat.clone());
                                    ui.close_menu();
                                }
                            }
                        });
                })
                .response
                .on_hover_text("Search all chats");
                new_chat = ui
                    .add_sized([28., 28.], egui::Button::new(icon::PLUS).frame(false))
                    .on_hover_text("New chat")
                    .clicked();
                let size = egui::vec2(ui.available_width(), 28.);
                if (self.s.tab_width - size.x).abs() > 1. {
                    self.s.reveal_tab = true;
                    self.s.tab_width = size.x;
                }
                ui.allocate_ui_with_layout(size, Layout::left_to_right(Align::Center), |ui| {
                    egui::ScrollArea::horizontal()
                        .id_salt(("chat-tabs", self.s.profile))
                        .animated(false)
                        .max_height(28.)
                        .auto_shrink([false, false])
                        .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysHidden)
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                let reveal = std::mem::take(&mut self.s.reveal_tab);
                                if self.s.active.is_none() {
                                    let response = ui.add_sized(
                                        [100., 28.],
                                        egui::Button::new("New chat").selected(true),
                                    );
                                    if reveal {
                                        response.scroll_to_me(Some(Align::Center));
                                    }
                                }
                                let count = self
                                    .s
                                    .rows
                                    .iter()
                                    .filter(|r| !self.s.closed_tabs.contains(&r.chat))
                                    .count()
                                    .max(1);
                                let width =
                                    ((size.x - 3. * count as f32) / count as f32).clamp(96., 210.);
                                for row in self
                                    .s
                                    .rows
                                    .iter()
                                    .filter(|r| !self.s.closed_tabs.contains(&r.chat))
                                {
                                    let active = Some(&row.chat) == self.s.active.as_ref();
                                    let (response, closed) =
                                        browser_tab(ui, &row.title, active, width);
                                    if closed {
                                        close = Some(row.chat.clone());
                                    }
                                    if reveal && active {
                                        response.scroll_to_me(Some(Align::Center));
                                    }
                                    if response.clicked() && !active {
                                        select = Some(row.chat.clone());
                                    }
                                }
                            });
                        });
                });
            });
        });
        if let Some(chat) = close {
            self.close_tab(&chat);
        } else if new_chat {
            self.open(None);
        } else if let Some(chat) = select {
            self.open(Some(chat));
        }
        if let Some(mut name) = self.s.rename.take() {
            let mut save = false;
            let mut cancel = false;
            ui.horizontal(|ui| {
                ui.label("Title");
                let field = ui.add(
                    egui::TextEdit::singleline(&mut name)
                        .desired_width((ui.available_width() - 80.).max(60.)),
                );
                save = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                save |= icon_button(ui, icon::CHECK, "Save title").clicked();
                cancel = icon_button(ui, icon::X, "Cancel").clicked();
            });
            if save && !name.trim().is_empty() {
                if let Some(chat) = self.s.active.clone() {
                    self.request(Request::Rename {
                        chat,
                        expected: self.s.page.version,
                        title: name,
                    });
                }
            } else if !cancel {
                self.s.rename = Some(name);
            }
        }
    }
    fn connection_icon(&self, ui: &mut egui::Ui) {
        let queued = self.s.rows.iter().filter(|r| r.pending).count();
        let (glyph, status, color) = if self.s.connected && queued == 0 {
            (
                icon::CHECK_CIRCLE,
                "Agent connected",
                if ui.visuals().dark_mode {
                    egui::Color32::from_rgb(112, 201, 146)
                } else {
                    egui::Color32::from_rgb(35, 119, 70)
                },
            )
        } else if self.s.connected {
            (icon::CLOCK, "Waiting to send", ui.visuals().warn_fg_color)
        } else if self.s.error.is_some() {
            (icon::PLUG, "Disconnected", ui.visuals().error_fg_color)
        } else {
            (
                icon::ARROWS_CLOCKWISE,
                "Connecting…",
                ui.visuals().warn_fg_color,
            )
        };
        ui.label(RichText::new(glyph).size(16.).color(color))
            .on_hover_ui(|ui| {
                ui.strong(status);
                egui::Grid::new("chat-status-values")
                    .num_columns(2)
                    .show(ui, |ui| {
                        ui.label("Chats");
                        ui.monospace(self.s.rows.len().to_string());
                        ui.end_row();
                        if self.s.connected {
                            ui.label("Providers");
                            ui.monospace(
                                self.s
                                    .choices
                                    .iter()
                                    .filter(|c| c.online)
                                    .count()
                                    .to_string(),
                            );
                            ui.end_row();
                        }
                        if queued > 0 {
                            ui.label("Queued chats");
                            ui.monospace(queued.to_string());
                            ui.end_row();
                        }
                    });
            });
    }
    fn profile_menu(&mut self, ui: &mut egui::Ui, named: bool) {
        let label = if named {
            format!(
                "{}  {}  {}",
                icon::USER_CIRCLE,
                self.s.name.chars().take(17).collect::<String>(),
                icon::CARET_DOWN
            )
        } else {
            icon::USER_CIRCLE.to_string()
        };
        let mut selected = None;
        let mut action = None;
        ui.menu_button(label, |ui| {
            ui.set_min_width(210.);
            if ui.ctx().os() == egui::os::OperatingSystem::Android {
                ui.spacing_mut().interact_size.y = 36.;
            }
            for entry in &self.s.profiles {
                crate::widgets::menu_row(ui, |ui| {
                    let (editing, pending) =
                        self.s
                            .profile_actions
                            .row(ui, entry, self.s.profiles.len() > 1);
                    if pending.is_some() {
                        action = pending;
                    }
                    if !editing {
                        crate::widgets::row_start(ui, |ui| {
                            if ui
                                .selectable_label(Some(entry.id) == self.s.profile, &entry.name)
                                .clicked()
                            {
                                selected = Some(entry.clone());
                                ui.close_menu();
                            }
                        });
                    }
                });
            }
        })
        .response
        .on_hover_text("Switch active profile");
        if let Some(action) = action {
            if self.s.flight.is_none() && self.client.switch.try_send(action).is_ok() {
                self.s.switching = true;
            } else {
                self.s
                    .report("Wait for the current request before changing a profile.".into());
            }
        }
        if let Some(profile) = selected {
            self.switch_profile(&profile);
        }
    }
    fn composer(&mut self, ui: &mut egui::Ui) {
        let mut submit = false;
        let selected = self
            .s
            .choices
            .iter()
            .find(|r| self.s.route.starts_with(&prefix(r)))
            .cloned();
        ui.horizontal(|ui| {
            let host_width = if ui.available_width() > 480. {
                150.
            } else {
                0.
            };
            let model_width = (ui.available_width() - host_width - 30.).max(100.);
            let label = selected.as_ref().map_or_else(
                || "Choose model".to_string(),
                |r| {
                    let k = prefix(r);
                    self.s
                        .route
                        .strip_prefix(&k)
                        .filter(|model| !model.is_empty() && *model != "auto")
                        .unwrap_or(&r.label)
                        .to_owned()
                },
            );
            if let Some(r) = &selected {
                icons::show(ui, &r.provider, 17.);
            }
            let mut choice = None;
            ui.allocate_ui_with_layout(
                egui::vec2(model_width, 28.),
                Layout::left_to_right(Align::Center),
                |ui| {
                    egui::menu::menu_custom_button(
                        ui,
                        egui::Button::new(format!("{} {label}", icon::CARET_DOWN))
                            .min_size(egui::vec2(0., 28.))
                            .wrap_mode(egui::TextWrapMode::Truncate),
                        |ui| {
                            egui::ScrollArea::vertical()
                                .max_height(270.)
                                .show(ui, |ui| {
                                    if self.s.choices.is_empty() {
                                        ui.weak("No providers available");
                                    }
                                    for c in &self.s.choices {
                                        let key = prefix(c);
                                        let active = self.s.route.starts_with(&key);
                                        let label = if self.s.choices.iter().any(|other| {
                                            other.label == c.label
                                                && (other.peer, &other.id) != (c.peer, &c.id)
                                        }) {
                                            format!("{} · {}", c.label, c.host)
                                        } else {
                                            c.label.clone()
                                        };
                                        ui.horizontal(|ui| {
                                            icons::show(ui, &c.provider, 18.);
                                            if ui
                                                .add_enabled(
                                                    c.online,
                                                    egui::Button::new(label).selected(active),
                                                )
                                                .on_hover_text(format!(
                                                    "{} · {}",
                                                    icons::name(&c.provider),
                                                    c.host
                                                ))
                                                .clicked()
                                            {
                                                choice = Some(key.clone());
                                                if c.models.len() == 1 {
                                                    ui.close_menu();
                                                }
                                            }
                                        });
                                        if active {
                                            let models = &c.models;
                                            if models.is_empty() {
                                                ui.weak("No text models");
                                            }
                                            if models.len() > 1 {
                                                ui.indent(&key, |ui| {
                                                    for m in models {
                                                        let model = format!("{key}{m}");
                                                        if ui
                                                            .selectable_label(
                                                                model == self.s.route,
                                                                m,
                                                            )
                                                            .clicked()
                                                        {
                                                            choice = Some(model);
                                                            ui.close_menu();
                                                        }
                                                    }
                                                });
                                            }
                                        }
                                    }
                                });
                        },
                    )
                    .response
                    .on_hover_text(selected.as_ref().map_or_else(
                        || label.clone(),
                        |c| {
                            format!(
                                "{label}\n{} · {} · {}",
                                icons::name(&c.provider),
                                c.label,
                                c.host
                            )
                        },
                    ));
                },
            );
            if host_width > 0.
                && let Some(c) = &selected
            {
                ui.add(egui::Label::new(RichText::new(&c.host).small().weak()).truncate());
            }
            if let Some(choice) = choice {
                self.s.manual = true;
                if choice.ends_with('/') {
                    self.pick(choice);
                } else {
                    self.s.route = choice;
                }
            }
        });
        if let Some(hint) = self.route_hint() {
            crate::widgets::hint(
                ui.add(egui::Label::new(RichText::new(&hint).small().weak()).truncate()),
                &hint,
            );
        }
        ui.add_space(4.);
        ui.horizontal_top(|ui| {
            let width = (ui.available_width() - 48. - ui.spacing().item_spacing.x).max(40.);
            // Keep space for history even when an Android keyboard reduces the viewport.
            let height = (ui.ctx().screen_rect().height() * 0.14).clamp(72., 104.);
            let id = self.draft_widget();
            if self.s.focus {
                ui.memory_mut(|m| m.request_focus(id));
                self.s.focus = false;
            }
            if ui.memory(|m| m.has_focus(id)) {
                submit = ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Enter));
            }
            let draft = self.s.drafts.entry(self.s.active.clone()).or_default();
            ui.allocate_ui_with_layout(
                egui::vec2(width, height),
                Layout::top_down(Align::Min),
                |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt(id.with("scroll"))
                        .max_height(height)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.add(
                                egui::TextEdit::multiline(draft)
                                    .id(id)
                                    .hint_text("Message Airs…")
                                    .frame(false)
                                    .desired_rows(3)
                                    .desired_width(ui.available_width())
                                    .min_size(egui::vec2(0., height))
                                    .char_limit(tsunagi::config::CHAT_INPUT_BYTES)
                                    .return_key(egui::KeyboardShortcut::new(
                                        egui::Modifiers::SHIFT,
                                        egui::Key::Enter,
                                    )),
                            );
                        });
                },
            );
            let ready = self.s.connected
                && self.s.flight.is_none()
                && !draft.trim().is_empty()
                && ((!self.s.route.is_empty() && self.s.route == self.s.page.model)
                    || selected.as_ref().is_some_and(|c| {
                        let key = prefix(c);
                        c.online && c.models.iter().any(|m| self.s.route == format!("{key}{m}"))
                    }));
            let stopping = self.s.page.busy && draft.is_empty();
            ui.vertical(|ui| {
                ui.add_space((height - 48.).max(0.));
                if stopping {
                    submit = false;
                    if composer_action(ui, icon::STOP, "Stop response", true).clicked()
                        && let Some(chat) = self.s.active.clone()
                        && let Some(token) = self.s.page.token.clone()
                    {
                        self.request(Request::Stop { chat, token });
                    }
                } else {
                    submit |= composer_action(ui, icon::PAPER_PLANE_RIGHT, "Send · Enter", ready)
                        .clicked();
                    submit &= ready;
                }
            });
        });
        if submit {
            self.send();
        }
    }
    fn route_hint(&self) -> Option<String> {
        let remembered =
            !self.s.page.busy && !self.s.page.model.is_empty() && self.s.route == self.s.page.model;
        let online = self.s.choices.iter().any(|c| {
            self.s
                .route
                .strip_prefix(&prefix(c))
                .is_some_and(|m| c.models.iter().any(|n| n == m))
        });
        if !self.s.connected {
            Some("Disconnected".into())
        } else if remembered && !online {
            let provider = self
                .s
                .page
                .messages
                .iter()
                .rev()
                .find(|m| m.model == self.s.route)
                .map_or("", |m| m.provider.as_str());
            match tsunagi_ai::conversation::next_model(
                &self.s.choices,
                &self.s.route,
                provider,
                self.s.page.network,
                |_| true,
            ) {
                Some((_, c, name)) => Some(format!(
                    "Next response · {} · {}",
                    if name == "auto" { &c.label } else { name },
                    c.host
                )),
                None => Some("Waiting for an available model…".into()),
            }
        } else if self.s.choices.is_empty() && self.s.page.total == 0 {
            Some("Waiting for an available provider…".into())
        } else {
            None
        }
    }
    fn history(&mut self, ui: &mut egui::Ui) {
        let mut next = None;
        let mut dismiss = None;
        let page = &self.s.page;
        let older = page.start > 0;
        let visible_end = page.start + page.messages.len();
        let newer = self.s.end.is_some() && visible_end < page.total;
        let anchor = if self.s.loading_page {
            None
        } else {
            self.s.anchor.take()
        };
        let width = ui.available_width();
        let mut toggled = None;
        let out = egui::ScrollArea::vertical()
            .id_salt(("messages", &self.s.active.as_ref().map(|c| (&c.id, c.home))))
            .stick_to_bottom(self.s.end.is_none())
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if older && ui.small_button("↑ Older").clicked() {
                    next = Some(false);
                }
                for (msg, parts) in page.messages.iter().zip(&self.s.blocks) {
                    if let Some(notice) = &msg.notice {
                        ui.weak(notice);
                    }
                    if page.waiting && page.token.as_deref() == Some(&msg.id) {
                        ui.weak("Waiting for an available model…");
                    }
                    let user = msg.role == "user";
                    let bubble = ui
                        .with_layout(
                            if user {
                                Layout::right_to_left(Align::Min)
                            } else {
                                Layout::left_to_right(Align::Min)
                            },
                            |ui| {
                                let fill = bubble_fill(ui.visuals(), user);
                                let ink = ui.visuals().strong_text_color();
                                let mut text_font = egui::TextStyle::Body.resolve(ui.style());
                                text_font.size = text_font.size.max(16.);
                                let max_width = ((if user || width > 540. {
                                    width * 0.88
                                } else {
                                    width
                                }) - 20.)
                                    .max(32.);
                                let content_width = if let (true, [drawing::Block::Text(text)]) =
                                    (user && !msg.pending, parts.as_slice())
                                {
                                    let mut job = text.layout(ui.style());
                                    job.wrap.max_width = max_width;
                                    ui.fonts(|f| f.layout_job(job))
                                        .size()
                                        .x
                                        .ceil()
                                        .min(max_width)
                                } else {
                                    max_width
                                };
                                // Register the bubble first so its context menu sits behind its controls.
                                ui.scope_builder(
                                    egui::UiBuilder::new().sense(egui::Sense::click()),
                                    |ui| {
                                        egui::Frame::new()
                                            .fill(fill)
                                            .corner_radius(8)
                                            .inner_margin(egui::Margin::symmetric(10, 7))
                                            .show(ui, |ui| {
                                                ui.set_max_width(content_width);
                                                ui.visuals_mut().override_text_color = Some(ink);
                                                ui.style_mut()
                                                    .text_styles
                                                    .insert(egui::TextStyle::Body, text_font);
                                                ui.vertical(|ui| {
                                                    if !user {
                                                        let provider = if msg.provider.is_empty() {
                                                            self.s
                                                                .choices
                                                                .iter()
                                                                .find(|c| {
                                                                    msg.model
                                                                        .starts_with(&prefix(c))
                                                                })
                                                                .map_or("", |c| &c.provider)
                                                        } else {
                                                            &msg.provider
                                                        };
                                                        avatar(
                                                            ui,
                                                            msg,
                                                            provider,
                                                            page.token.as_deref() == Some(&msg.id)
                                                                && !page.waiting,
                                                        );
                                                        if parts.is_empty()
                                                            && page.token.as_deref()
                                                                == Some(&msg.id)
                                                            && !page.waiting
                                                        {
                                                            ui.spinner();
                                                        }
                                                    }
                                                    for (idx, part) in parts.iter().enumerate() {
                                                        let open = self
                                                            .s
                                                            .folds
                                                            .states
                                                            .get(&(msg.id.clone(), idx))
                                                            .copied()
                                                            .unwrap_or(false);
                                                        let key = ui.id().with((
                                                            "chat-code",
                                                            self.s.folds.view,
                                                            &msg.id,
                                                            idx,
                                                        ));
                                                        if let Some(open) =
                                                            drawing::show(ui, part, key, open)
                                                        {
                                                            toggled =
                                                                Some((msg.id.clone(), idx, open));
                                                        }
                                                    }
                                                    if let Some(e) = &msg.error {
                                                        ui.colored_label(
                                                            ui.visuals().error_fg_color,
                                                            e,
                                                        );
                                                    }
                                                    if msg.pending {
                                                        ui.horizontal(|ui| {
                                                            ui.weak(format!(
                                                                "{} Queued on this device",
                                                                icon::CLOCK
                                                            ));
                                                            if msg.error.is_some()
                                                                && icon_button(
                                                                    ui,
                                                                    icon::X,
                                                                    "Remove from queue",
                                                                )
                                                                .clicked()
                                                            {
                                                                dismiss = Some(msg.id.clone());
                                                            }
                                                        });
                                                    }
                                                });
                                            });
                                    },
                                )
                                .response
                                .context_menu(|ui| {
                                    if ui.button("Copy").clicked() {
                                        ui.ctx().copy_text(msg.content.clone());
                                        ui.close_menu();
                                    }
                                });
                            },
                        )
                        .response;
                    if let Some((id, align)) = &anchor
                        && id == &msg.id
                    {
                        bubble.scroll_to_me_animation(
                            Some(*align),
                            egui::style::ScrollAnimation::none(),
                        );
                    }
                    ui.add_space(5.);
                }
                if newer && ui.small_button("Newer ↓").clicked() {
                    next = Some(true);
                }
            });
        if !self.s.loading_page
            && out
                .inner_rect
                .contains(ui.input(|i| i.pointer.hover_pos().unwrap_or_default()))
        {
            let wheel = ui.input(|i| i.raw_scroll_delta.y);
            if older && wheel > 0. && out.state.offset.y < 14. {
                next = Some(false);
            }
            if newer
                && wheel < 0.
                && out.state.offset.y + out.inner_rect.height() >= out.content_size.y - 14.
            {
                next = Some(true);
            }
        }
        if let Some(forward) = next
            && !self.s.loading_page
        {
            let end = if forward {
                let end = visible_end + tsunagi::config::CHAT_PAGE_SIZE - 2;
                (end < page.total).then_some(end)
            } else {
                Some(page.start + 2)
            };
            let mark = if forward {
                page.messages.last()
            } else {
                page.messages.first()
            }
            .map(|m| m.id.clone());
            self.fetch(end);
            self.s.anchor = mark.map(|id| (id, if forward { Align::Max } else { Align::Min }));
        }
        if let Some((message, index, open)) = toggled {
            self.s.folds.states.insert((message.clone(), index), open);
            self.s.folds.default_open = open;
            if let Some(chat) = self.s.active.clone() {
                self.request(Request::SetFold {
                    fold: Fold {
                        chat,
                        message,
                        block: index as u32,
                        open,
                    },
                });
            }
        }
        if let Some(message) = dismiss {
            self.request(Request::Dismiss { message });
        }
    }
}

fn browser_tab(ui: &mut egui::Ui, title: &str, active: bool, width: f32) -> (egui::Response, bool) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, 28.), egui::Sense::hover());
    let close_rect = egui::Rect::from_min_max(egui::pos2(rect.right() - 26., rect.top()), rect.max);
    let body = egui::Rect::from_min_max(rect.min, egui::pos2(close_rect.left(), rect.bottom()));
    let response = ui.interact(
        body,
        ui.id().with(("tab", title, rect.min.x.to_bits())),
        egui::Sense::click(),
    );
    let close = ui.interact(close_rect, response.id.with("close"), egui::Sense::click());
    let fill = if active {
        ui.visuals().widgets.open.bg_fill
    } else if response.hovered() {
        ui.visuals().widgets.hovered.weak_bg_fill
    } else {
        ui.visuals().faint_bg_color
    };
    ui.painter().rect_filled(
        rect,
        egui::CornerRadius {
            nw: 8,
            ne: 8,
            sw: 0,
            se: 0,
        },
        fill,
    );
    if active {
        ui.painter().hline(
            rect.x_range().shrink(8.),
            rect.bottom() - 1.,
            egui::Stroke::new(2_f32, ui.visuals().hyperlink_color),
        );
    }
    let mut job = egui::text::LayoutJob::simple_singleline(
        title.to_owned(),
        egui::FontId::proportional(13.),
        ui.visuals().text_color(),
    );
    job.wrap.max_width = (body.width() - 12.).max(1.);
    job.wrap.max_rows = 1;
    job.wrap.break_anywhere = true;
    let galley = ui.fonts(|f| f.layout_job(job));
    ui.painter().galley(
        egui::pos2(body.left() + 9., body.center().y - galley.size().y / 2.),
        galley,
        ui.visuals().text_color(),
    );
    if close.hovered() {
        ui.painter().rect_filled(
            close_rect.shrink(4.),
            4.,
            ui.visuals().widgets.hovered.bg_fill,
        );
    }
    ui.painter().text(
        close_rect.center(),
        egui::Align2::CENTER_CENTER,
        icon::X,
        egui::FontId::proportional(13.),
        ui.visuals().text_color(),
    );
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::WidgetType::SelectableLabel, true, active, title)
    });
    let closed = close.clicked() || response.clicked_by(egui::PointerButton::Middle);
    close.on_hover_text("Close tab (keeps chat in history)");
    (response.on_hover_text(title), closed)
}
