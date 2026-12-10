use super::{Command, Editor, EndpointRow, Network, egui};
use egui_phosphor::regular as icon;
use tsunagi::ai::EndpointBadge;
use tsunagi_ai::codex_cli::CliKind;

pub(super) fn show(ui: &mut egui::Ui, state: &mut Network, network: bool) -> Option<Command> {
    let mut command = None;
    ui.horizontal(|ui| {
        ui.selectable_value(&mut state.manage, true, "My endpoints");
        ui.selectable_value(
            &mut state.manage,
            false,
            if network {
                "Shared on this network"
            } else {
                "Shared with me"
            },
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if state.manage && ui.button(format!("{} Add endpoint", icon::PLUS)).clicked() {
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
    if ui.available_width() >= 555. {
        let height = ui.available_height();
        let list_width = (ui.available_width() * 0.32).clamp(168., 235.);
        ui.horizontal_top(|ui| {
            ui.allocate_ui_with_layout(
                egui::vec2(list_width, height),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    ui.set_width(list_width);
                    egui::ScrollArea::vertical()
                        .id_salt("endpoint-list")
                        .show(ui, |ui| {
                            let mut previous = None;
                            let mut sorted = rows.clone();
                            sorted.sort_by_key(|r| (&r.peer_name, &r.peer, &r.name, &r.id));
                            for row in sorted {
                                if previous != Some(&row.peer) {
                                    ui.add_space(5.);
                                    ui.label(egui::RichText::new(&row.peer_name).small().strong())
                                        .on_hover_text(&row.peer);
                                    previous = Some(&row.peer);
                                }
                                if ui
                                    .add_sized(
                                        [list_width, 26.],
                                        egui::Button::new(&row.name)
                                            .truncate()
                                            .selected(row.url == current.url),
                                    )
                                    .on_hover_text(&row.name)
                                    .clicked()
                                {
                                    state.selected = Some(row.url.clone());
                                }
                            }
                        });
                },
            );
            ui.separator();
            ui.vertical(|ui| {
                ui.set_width(ui.available_width());
                egui::ScrollArea::vertical()
                    .id_salt("endpoint-detail")
                    .show(ui, |ui| {
                        command = detail(ui, state, current).or(command.take());
                    });
            });
        });
    } else {
        egui::ComboBox::from_id_salt("choose-endpoint")
            .width(ui.available_width())
            .selected_text(format!("{} / {}", current.peer_name, current.name))
            .show_ui(ui, |ui| {
                for r in rows {
                    if ui
                        .selectable_label(
                            r.url == current.url,
                            format!("{} / {}", r.peer_name, r.name),
                        )
                        .clicked()
                    {
                        state.selected = Some(r.url.clone());
                    }
                }
            });
        egui::ScrollArea::vertical()
            .id_salt("compact-detail")
            .show(ui, |ui| {
                command = detail(ui, state, current).or(command.take());
            });
    }
    command
}

fn detail(ui: &mut egui::Ui, state: &mut Network, row: &EndpointRow) -> Option<Command> {
    let mut action = None;
    ui.add_space(4.);
    ui.heading(&row.name);
    ui.horizontal_wrapped(|ui| {
        let color = if row.online {
            egui::Color32::from_rgb(83, 185, 120)
        } else {
            ui.visuals().weak_text_color()
        };
        ui.colored_label(color, if row.online { "Online" } else { "Offline" });
        tsunagi_ui::chat::provider_icon(ui, row.provider(state.manage), 16.);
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
            super::codex_picker::indicators(ui, last.and_then(|check| check.status));
            let check = ui
                .add_enabled(
                    !state.busy,
                    egui::Button::new(icon::MAGNIFYING_GLASS)
                        .small()
                        .frame(false),
                )
                .on_hover_text("Check this worker's CLI and sign-in")
                .clicked();
            if !state.busy && (check || last.is_none()) {
                action = Some(Command::CodexStatus { id: row.id.clone() });
            }
        }
        ui.label(&row.peer_name).on_hover_text(&row.peer);
    });
    if state.manage {
        ui.add_enabled_ui(!state.busy, |ui| {
            ui.horizontal_wrapped(|ui| {
                if let Some(view) = &state.view {
                    ui.menu_button("Network sharing", |ui| {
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
                    });
                }
                if ui.small_button("Edit").clicked() {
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
                if ui.small_button("Delete…").clicked() {
                    state.delete = Some(row.id.clone());
                }
            });
            if state.delete.as_ref() == Some(&row.id) {
                ui.label(format!("Delete “{}” from this profile?", row.name));
                ui.horizontal(|ui| {
                    if ui.small_button("Cancel").clicked() {
                        state.delete = None;
                    }
                    if ui.small_button("Delete endpoint").clicked() {
                        state.delete = None;
                        action = Some(Command::Delete { id: row.id.clone() });
                    }
                });
            }
        });
    }
    ui.add_space(8.);
    if !state.manage || (row.published && !row.url.contains("/p/")) {
        ui.horizontal(|ui| {
            ui.label("API URL");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Copy URL").clicked() {
                    ui.ctx().copy_text(row.url.clone());
                }
                ui.add(
                    egui::Label::new(egui::RichText::new(&row.url).monospace().small().weak())
                        .truncate(),
                )
                .on_hover_text(&row.url);
            });
        });
    }
    ui.add_space(6.);
    ui.separator();
    ui.horizontal(|ui| {
        ui.strong(format!("Models ({})", row.models.len()));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui
                .add_enabled(
                    row.online && !state.busy,
                    egui::Button::new("Refresh models").small(),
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
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if model.kind == "llm"
                        && ui
                            .add_enabled(
                                !state.busy && row.online,
                                egui::Button::new(if running { "Testing…" } else { "Test" }),
                            )
                            .clicked()
                    {
                        action = Some(Command::Test {
                            peer: row.peer.clone(),
                            endpoint: row.id.clone(),
                            model: model.id.clone(),
                        });
                    }
                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        ui.add(
                            egui::Label::new(egui::RichText::new(&model.id).strong()).truncate(),
                        )
                        .on_hover_text(&model.id);
                    });
                });
            });
            let t = &model.test;
            let status = ui.horizontal_wrapped(|ui| {
                ui.small(if running { "Testing…" } else { &t.status });
                if let Some(ms) = t.first_text_ms {
                    ui.small(format!("First text {ms} ms"));
                }
                if let Some(rate) = t.tokens_per_second {
                    ui.small(format!("{rate:.1} tok/s"));
                }
                if model.kind != "llm" {
                    ui.small(&model.kind);
                }
            });
            if let Some(at) = t.tested_at {
                status.response.on_hover_ui(|ui| {
                    ui.label(format!("Test time (Unix) {at}"));
                    if let Some(ms) = t.latency_ms {
                        ui.label(format!("Total time {ms} ms"));
                    }
                    if let Some(n) = t.output_tokens {
                        ui.label(format!("Output tokens {n}"));
                    }
                    if let Some(n) = t.generation_speed {
                        ui.label(format!("Generation {n:.1} tok/s"));
                    }
                });
            }
            if let Some(e) = &t.error {
                ui.colored_label(ui.visuals().error_fg_color, e);
            }
        });
    }
    action
}

fn edit(ui: &mut egui::Ui, state: &mut Network) -> Option<Command> {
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
                    super::codex_picker::indicators(ui, Some(*status));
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
            egui::TextEdit::singleline(&mut edit.key)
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
                key: (!edit.codex && !edit.key.is_empty()).then(|| edit.key.clone()),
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
