use super::{Catalog as Network, CliPicker, Editor};
use egui_phosphor::regular as icon;
use tsunagi::ai::EndpointBadge;
use tsunagi_ai::codex_cli::CliKind;
use tsunagi_ai::{Command, EndpointRow};

/// Draw a responsive catalog and return at most one management gesture.
pub fn show<P: CliPicker>(
    ui: &mut egui::Ui,
    state: &mut Network<P>,
    network: bool,
) -> Option<Command> {
    let mut command = None;
    ui.horizontal(|ui| {
        ui.selectable_value(&mut state.manage, true, "My endpoints");
        ui.selectable_value(
            &mut state.manage,
            false,
            if network { "Network" } else { "Shared" },
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if state.manage && action_icon(ui, icon::PLUS, "Add endpoint", !state.busy).clicked() {
                state.editor = Some(Editor::default());
                state.delete = None;
            } else if state.busy {
                ui.spinner();
            }
        });
    });
    ui.separator();
    if let Some(error) = &state.error {
        ui.horizontal_wrapped(|ui| {
            ui.colored_label(ui.visuals().error_fg_color, error);
            if !state.busy && ui.small_button("Refresh").clicked() {
                command = Some(Command::List);
            }
        });
    }
    if state.manage && state.editor.is_some() {
        return egui::ScrollArea::vertical()
            .id_salt("provider-form")
            .show(ui, |ui| edit(ui, state))
            .inner
            .or(command);
    }
    let Some(view) = state.view.clone() else {
        if state.error.is_none() {
            ui.weak("Loading endpoints…");
        }
        return command;
    };
    if !state.manage && state.filter.is_some() && ui.small_button("Show all devices").clicked() {
        state.filter = None;
    }
    let rows: Vec<_> = if state.manage {
        view.mine.iter().collect()
    } else {
        view.rows
            .iter()
            .filter(|r| r.online && state.filter.as_ref().is_none_or(|p| p == &r.peer))
            .collect()
    };
    if rows.is_empty() {
        ui.add_space(12.);
        ui.strong(if state.manage {
            "No endpoints in this profile"
        } else {
            "No published endpoints"
        });
        ui.label(if state.manage {
            "Choose a device to host an HTTP API, Codex CLI or Claude Code."
        } else {
            "An endpoint appears here when a device publishes it to this network."
        });
        return command;
    }
    let current = rows
        .iter()
        .find(|r| Some(&r.url) == state.selected.as_ref())
        .copied()
        .or_else(|| rows.iter().find(|r| r.online).copied())
        .unwrap_or(rows[0]);
    state.selected = Some(current.url.clone());
    let mut sorted = rows.clone();
    sorted.sort_by_key(|r| (&r.peer_name, &r.peer, &r.name, &r.id));
    egui::ScrollArea::vertical()
        .id_salt("endpoint-tiles")
        .max_height((ui.ctx().screen_rect().height() * 0.34).clamp(64., 210.))
        .auto_shrink([false, true])
        .show(ui, |ui| {
            let columns = ((ui.available_width() + 8.) / 220.).floor().clamp(1., 3.) as usize;
            let width = (ui.available_width() - ui.spacing().item_spacing.x * (columns - 1) as f32)
                / columns as f32;
            for group in sorted.chunks(columns) {
                ui.horizontal(|ui| {
                    for row in group {
                        if endpoint_tile(ui, row, state.manage, row.url == current.url, width)
                            .clicked()
                        {
                            state.selected = Some(row.url.clone());
                            state.delete = None;
                        }
                    }
                });
            }
        });
    ui.add_space(6.);
    ui.separator();
    let current = rows
        .iter()
        .find(|r| Some(&r.url) == state.selected.as_ref())
        .copied()
        .unwrap_or(current);
    egui::ScrollArea::vertical()
        .id_salt(("endpoint-detail", &current.url))
        .auto_shrink([false, false])
        .show(ui, |ui| {
            command = detail(ui, state, current).or(command.take());
        });
    command
}

fn action_icon(ui: &mut egui::Ui, glyph: &str, description: &str, enabled: bool) -> egui::Response {
    let response = ui
        .add_enabled_ui(enabled, |ui| {
            ui.add_sized(
                [30., 30.],
                egui::Button::new(egui::RichText::new(glyph).size(18.)),
            )
        })
        .inner;
    response
        .widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, enabled, description));
    crate::widgets::hint(response, description)
}

fn availability(ui: &mut egui::Ui, online: bool) {
    let color = if online {
        egui::Color32::from_rgb(83, 185, 120)
    } else {
        ui.visuals().weak_text_color()
    };
    crate::widgets::hint(
        ui.colored_label(
            color,
            if online {
                icon::CHECK_CIRCLE
            } else {
                icon::PLUG
            },
        ),
        if online { "Online" } else { "Offline" },
    );
}

fn endpoint_tile(
    ui: &mut egui::Ui,
    row: &EndpointRow,
    owned: bool,
    selected: bool,
    width: f32,
) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(egui::vec2(width, 58.), egui::Sense::click());
    let visuals = ui.style().interact_selectable(&response, selected);
    ui.painter().rect(
        rect,
        6.,
        visuals.bg_fill,
        visuals.bg_stroke,
        egui::StrokeKind::Inside,
    );
    let mut content = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(rect.shrink(7.))
            .layout(egui::Layout::top_down(egui::Align::Min)),
    );
    content.spacing_mut().item_spacing = egui::vec2(5., 3.);
    content.horizontal(|ui| {
        crate::chat::provider_icon(ui, row.provider(owned), 18.);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            availability(ui, row.online);
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                ui.add(egui::Label::new(egui::RichText::new(&row.name).strong()).truncate());
            });
        });
    });
    content.horizontal(|ui| {
        ui.weak(icon::DESKTOP);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if !row.publications.is_empty() || (!owned && row.published) {
                ui.weak(icon::SHARE_NETWORK);
            }
            if row.api_url.is_some() {
                ui.colored_label(ui.visuals().hyperlink_color, icon::PLUG)
                    .on_hover_text("Local API activated");
            }
            ui.weak(format!("{} {}", icon::STACK, row.models.len()));
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                ui.add(egui::Label::new(egui::RichText::new(&row.peer_name).small()).truncate());
            });
        });
    });
    let detail = format!(
        "{} · {}\n{} · {} models\n{}",
        row.name,
        if row.online { "Online" } else { "Offline" },
        row.peer_name,
        row.models.len(),
        match row.badge {
            EndpointBadge::Remote => "HTTP API",
            EndpointBadge::Local if !owned => "CLI",
            EndpointBadge::Local => match row.cli {
                CliKind::Claude => "Claude Code",
                CliKind::Codex => "Codex CLI",
            },
        }
    );
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::WidgetType::SelectableLabel, true, selected, &detail)
    });
    crate::widgets::hint(response, &detail)
}

fn endpoint_actions<P: CliPicker>(
    ui: &mut egui::Ui,
    state: &mut Network<P>,
    row: &EndpointRow,
) -> Option<Command> {
    let mut action = None;
    if state.manage {
        ui.add_enabled_ui(!state.busy, |ui| {
            if let Some(view) = &state.view {
                ui.menu_button(icon::SHARE_NETWORK, |ui| {
                    if view.networks.is_empty() {
                        ui.weak("No networks configured");
                    }
                    for (network, name) in &view.networks {
                        let mut shared = row.publications.contains(&network.to_string());
                        if ui.checkbox(&mut shared, name).changed() {
                            action = Some(Command::Share {
                                id: row.id.clone(),
                                network: *network,
                                enabled: shared,
                            });
                        }
                    }
                })
                .response
                .on_hover_text("Network sharing");
            }
            if action_icon(ui, icon::PENCIL_SIMPLE, "Edit endpoint", true).clicked() {
                state.editor = Some(Editor {
                    host: row.peer.clone(),
                    id: Some(row.id.clone()),
                    name: row.name.clone(),
                    cli: row.cli,
                    codex: row.badge == EndpointBadge::Local,
                    address: row
                        .address
                        .clone()
                        .filter(|_| row.badge == EndpointBadge::Remote)
                        .unwrap_or_default(),
                    executable: row
                        .address
                        .clone()
                        .filter(|_| row.badge == EndpointBadge::Local)
                        .unwrap_or_default(),
                    ..Editor::default()
                });
            }
            if action_icon(ui, icon::TRASH, "Delete endpoint", true).clicked() {
                state.delete = Some(row.id.clone());
            }
        });
        if state.delete.as_ref() == Some(&row.id)
            && let Some(accept) = crate::widgets::confirm_dialog(
                ui.ctx(),
                "delete-endpoint".into(),
                "Delete endpoint?",
                &format!("Remove “{}” from this profile?", row.name),
                "Cancel",
                "Delete",
            )
        {
            if accept && !state.busy {
                action = Some(Command::Delete { id: row.id.clone() });
            }
            state.delete = None;
        }
    }
    action
}

fn detail<P: CliPicker>(
    ui: &mut egui::Ui,
    state: &mut Network<P>,
    row: &EndpointRow,
) -> Option<Command> {
    let mut action = None;
    ui.add_space(4.);
    ui.horizontal(|ui| {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if state.manage {
                ui.allocate_ui_with_layout(
                    egui::vec2(110., 30.),
                    egui::Layout::right_to_left(egui::Align::Center),
                    |ui| {
                        action = endpoint_actions(ui, state, row);
                    },
                );
            }
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                ui.add(
                    egui::Label::new(egui::RichText::new(&row.name).size(17.).strong()).truncate(),
                );
            });
        });
    });
    ui.horizontal_wrapped(|ui| {
        availability(ui, row.online);
        crate::chat::provider_icon(ui, row.provider(state.manage), 16.);
        ui.weak(match row.badge {
            EndpointBadge::Remote => "HTTP API",
            EndpointBadge::Local if !state.manage => "CLI",
            EndpointBadge::Local => match row.cli {
                CliKind::Claude => "Claude Code",
                CliKind::Codex => "Codex CLI",
            },
        });
        if state.manage && row.badge == EndpointBadge::Local {
            let last = state
                .worker_status
                .as_ref()
                .filter(|check| check.url == row.url && check.address == row.address);
            super::indicators(ui, last.and_then(|check| check.status));
            let check = ui
                .add_enabled(
                    !state.busy,
                    egui::Button::new(icon::MAGNIFYING_GLASS)
                        .small()
                        .frame(false),
                )
                .on_hover_text("Check this worker's CLI and sign-in")
                .clicked();
            if !state.busy && action.is_none() && (check || last.is_none()) {
                action = Some(Command::CodexStatus { id: row.id.clone() });
            }
        }
        ui.label(&row.peer_name).on_hover_text(&row.peer);
    });
    ui.add_space(8.);
    let mut enabled = row.api_url.is_some();
    if ui
        .add_enabled(
            !state.busy,
            egui::Checkbox::new(&mut enabled, "Activate API"),
        )
        .on_hover_text("Serve this endpoint through the OpenAI API on this device")
        .changed()
    {
        action = Some(Command::Api {
            peer: row.peer.clone(),
            endpoint: row.id.clone(),
            enabled,
        });
    }
    if let Some(url) = &row.api_url {
        ui.horizontal(|ui| {
            if action_icon(ui, icon::COPY, "Copy API URL", true).clicked() {
                ui.ctx().copy_text(url.clone());
            }
            ui.add(egui::Label::new(egui::RichText::new(url).monospace().small()).truncate())
                .on_hover_text(url);
        });
    }
    if let Some(view) = &state.view {
        if let Some(error) = &view.api_error {
            ui.colored_label(ui.visuals().error_fg_color, error);
        }
        if let Some(url) = &view.local_api {
            ui.menu_button("Combined API", |ui| {
                ui.label("All activated providers");
                ui.monospace(url);
                if ui.button("Copy URL").clicked() {
                    ui.ctx().copy_text(url.clone());
                    ui.close_menu();
                }
            });
        }
    }
    ui.add_space(6.);
    ui.separator();
    ui.horizontal(|ui| {
        ui.strong(format!("Models ({})", row.models.len()));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if action_icon(
                ui,
                icon::ARROWS_CLOCKWISE,
                "Refresh models",
                row.online && !state.busy,
            )
            .clicked()
            {
                action = Some(Command::Models {
                    peer: row.peer.clone(),
                    endpoint: row.id.clone(),
                });
            }
        });
    });
    if row.online
        && row.models.is_empty()
        && state.loaded.as_ref() != Some(&row.url)
        && !state.busy
        && action.is_none()
    {
        action = Some(Command::Models {
            peer: row.peer.clone(),
            endpoint: row.id.clone(),
        });
        state.loaded = Some(row.url.clone());
    }
    if row.models.is_empty() {
        ui.weak(if !row.online {
            "Models unavailable while this device is offline."
        } else if state.busy || matches!(action, Some(Command::Models { .. })) {
            "Loading models…"
        } else {
            "No models returned."
        });
    }
    for model in &row.models {
        let running = state
            .testing
            .as_ref()
            .is_some_and(|(p, e, m)| p == &row.peer && e == &row.id && m == &model.id);
        let t = &model.test;
        egui::Frame::group(ui.style())
            .inner_margin(6)
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if model.kind == "llm"
                            && action_icon(
                                ui,
                                if running { icon::HOURGLASS } else { icon::PLAY },
                                "Test model",
                                !state.busy && row.online,
                            )
                            .clicked()
                        {
                            action = Some(Command::Test {
                                peer: row.peer.clone(),
                                endpoint: row.id.clone(),
                                model: model.id.clone(),
                            });
                        }
                        let (glyph, color) = if running {
                            (icon::HOURGLASS, ui.visuals().warn_fg_color)
                        } else if t.error.is_some() {
                            (icon::WARNING_CIRCLE, ui.visuals().error_fg_color)
                        } else if t.status == "Ready" {
                            (icon::CHECK_CIRCLE, egui::Color32::from_rgb(83, 185, 120))
                        } else {
                            (icon::CIRCLE_DASHED, ui.visuals().weak_text_color())
                        };
                        crate::widgets::hint(
                            ui.colored_label(color, glyph),
                            &format!(
                                "{}\nLatency: {} ms\nFirst text: {} ms\nOutput tokens: {}",
                                if running { "Testing" } else { &t.status },
                                t.latency_ms.map_or("—".into(), |n| n.to_string()),
                                t.first_text_ms.map_or("—".into(), |n| n.to_string()),
                                t.output_tokens.map_or("—".into(), |n| n.to_string())
                            ),
                        );
                        if ui.available_width() > 270. {
                            if let Some(rate) = t.tokens_per_second {
                                ui.small(format!("{rate:.1} tok/s"));
                            }
                            if let Some(ms) = t.first_text_ms {
                                ui.small(format!("{ms} ms"));
                            }
                        }
                        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                            ui.weak(if model.kind == "llm" {
                                icon::CHAT_TEXT
                            } else {
                                icon::STACK
                            });
                            ui.add(
                                egui::Label::new(egui::RichText::new(&model.id).strong())
                                    .truncate(),
                            )
                            .on_hover_text(&model.id);
                        });
                    });
                });
                if let Some(error) = &t.error {
                    ui.colored_label(ui.visuals().error_fg_color, error);
                }
            });
    }
    action
}

fn edit<P: CliPicker>(ui: &mut egui::Ui, state: &mut Network<P>) -> Option<Command> {
    let edit = state.editor.as_mut()?;
    let mut action = None;
    let mut cancel = false;
    ui.set_max_width(500.);
    ui.add_space(8.);
    ui.heading(if edit.id.is_some() {
        "Edit endpoint"
    } else {
        "Add endpoint"
    });
    ui.add_space(8.);
    ui.horizontal(|ui| {
        ui.selectable_value(&mut edit.codex, false, "HTTP API");
        for (kind, label) in [
            (CliKind::Codex, "Codex CLI"),
            (CliKind::Claude, "Claude Code"),
        ] {
            if ui
                .selectable_label(edit.codex && edit.cli == kind, label)
                .clicked()
                && (!edit.codex || edit.cli != kind)
            {
                edit.codex = true;
                edit.cli = kind;
                edit.executable.clear();
                edit.installs.clear();
                edit.picker = Default::default();
            }
        }
    });
    ui.add_space(8.);
    if let Some(view) = &state.view {
        if edit.host.is_empty() {
            edit.host = view.device.clone();
        }
        if !P::LOCAL
            && edit.codex
            && edit.id.is_none()
            && edit.host == view.device
            && let Some((id, _)) = view.devices.first()
        {
            edit.host = id.clone();
        }
        let before = edit.host.clone();
        let own = (view.device.clone(), "This device".to_owned());
        let devices = std::iter::once(&own).chain(&view.devices);
        let name = devices
            .clone()
            .find(|(id, _)| id == &edit.host)
            .map(|(_, n)| n.as_str())
            .unwrap_or("Choose device");
        ui.add_enabled_ui(edit.id.is_none(), |ui| {
            egui::ComboBox::from_label("Serving device")
                .selected_text(name)
                .show_ui(ui, |ui| {
                    for (id, name) in devices {
                        ui.selectable_value(
                            &mut edit.host,
                            id.clone(),
                            if name.is_empty() { id } else { name },
                        );
                    }
                });
        });
        if before != edit.host {
            edit.executable.clear();
            edit.installs.clear();
        }
    }
    ui.label("Display name");
    ui.add(
        egui::TextEdit::singleline(&mut edit.name)
            .hint_text("Name shown to peers")
            .desired_width(f32::INFINITY),
    );
    ui.label(if edit.codex {
        "Executable or worker address"
    } else {
        "API base URL"
    });
    if edit.codex {
        if state.view.as_ref().is_some_and(|v| edit.host != v.device) {
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(!state.busy, egui::Button::new("Find installed CLI"))
                    .clicked()
                {
                    action = Some(match edit.cli {
                        CliKind::Claude => Command::ScanClaude,
                        CliKind::Codex => Command::ScanCodex,
                    });
                }
                if state.busy {
                    ui.spinner();
                }
            });
            ui.selectable_value(&mut edit.executable, String::new(), "Automatic selection");
            for (path, status) in &edit.installs {
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut edit.executable, path.clone(), path);
                    super::indicators(ui, Some(*status));
                });
            }
        } else {
            edit.picker.field(ui, &mut edit.executable);
        }
    } else {
        ui.add(
            egui::TextEdit::singleline(&mut edit.address)
                .hint_text("http://127.0.0.1:8000/v1")
                .desired_width(f32::INFINITY),
        );
        ui.label("API key");
        ui.add(
            egui::TextEdit::singleline(&mut *edit.key)
                .id(egui::Id::new("endpoint-api-key"))
                .password(true)
                .hint_text(if edit.id.is_some() {
                    "Optional · saved key applies to the same URL"
                } else {
                    "Optional"
                })
                .desired_width(f32::INFINITY),
        );
    }
    ui.add_space(8.);
    ui.horizontal(|ui| {
        if ui
            .add_enabled(
                !state.busy
                    && !edit.name.trim().is_empty()
                    && (!edit.codex
                        || P::LOCAL
                        || state.view.as_ref().is_some_and(|v| edit.host != v.device))
                    && (edit.codex || !edit.address.trim().is_empty()),
                egui::Button::new("Save endpoint"),
            )
            .clicked()
        {
            action = Some(Command::Save {
                id: edit.id.clone(),
                name: edit.name.trim().into(),
                codex: edit.codex,
                cli: edit.cli,
                selection: None,
                address: if edit.codex {
                    &edit.executable
                } else {
                    &edit.address
                }
                .trim()
                .into(),
                key: (!edit.codex && !edit.key.is_empty()).then(|| edit.key.to_string()),
            });
        }
        cancel = ui
            .add_enabled(!state.busy, egui::Button::new("Cancel"))
            .clicked();
    });
    if cancel {
        state.editor = None;
    }
    action
}

#[cfg(test)]
#[path = "catalog_tests.rs"]
mod tests;
