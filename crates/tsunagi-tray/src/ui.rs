//! The main window: a compact overview. Per-network detail (the full peer
//! table with inline plots) lives in a separate devices window (see
//! [`crate::devices`]), opened from each tile.
//!
//! Pure rendering: state comes from the snapshot and the traffic sampler, a
//! change to a switch or button sends a [`tsunagi_ui::client::Command`] to the worker, and local UI
//! state (the join form, the unit toggle, which devices windows are open, an
//! in-progress hostname edit) lives in [`UiState`].

pub(crate) use tsunagi_ui::home::UiState;

use eframe::egui;
use egui_phosphor::regular as icon;

use crate::agent::{AgentClient, Snapshot};
use crate::devices;
use crate::stats::Traffic;

pub(super) fn home_height(chrome: f32, pitch: f32, screen: Option<f32>) -> f32 {
    let limit = screen.map_or(650., |h| h - 80.).max(144.);
    (chrome + 4. * pitch).clamp(144., limit)
}

#[derive(Default)]
pub(crate) struct Windows {
    deck: tsunagi_ui::deck::Deck,
    pub(super) extensions: tsunagi_ui::Extensions,
    chat: Option<tsunagi_ui::chat::Chat>,
    monitor: Option<crate::monitor::Monitor>,
}
/// Draws the main window.
pub(crate) fn draw(
    ctx: &egui::Context,
    agent: &AgentClient,
    state: &mut UiState,
    snapshot: &Snapshot,
    traffic: &Traffic,
    windows: &mut Windows,
    runtime: &tokio::runtime::Handle,
) {
    let Windows {
        deck,
        extensions,
        chat,
        monitor,
    } = windows;
    let profile = snapshot
        .profiles
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .map(|p| p.active.to_string());
    let group = snapshot.group.as_ref().and_then(|r| r.as_ref().ok());
    let plugins = group.map(|g| g.plugins).unwrap_or_default();
    let access = agent.ai.access(profile.as_deref());
    if let Some(action) =
        tsunagi_ui::pairing::approval_banner(ctx, group.map(AsRef::as_ref), snapshot.busy)
    {
        agent.change_group(action);
    }

    egui::TopBottomPanel::top("top").show(ctx, |ui| {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.heading("tsunagi");
            ui.label(
                egui::RichText::new(env!("CARGO_PKG_VERSION"))
                    .small()
                    .weak(),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if tsunagi_ui::widgets::icon_button(ui, icon::INFO, "About Tsunagi").clicked() {
                    state.about_open = true;
                }
                if snapshot.busy {
                    ui.add(egui::Spinner::new());
                }
                if let Some(action) =
                    tsunagi_ui::pairing::plugin_menu(ui, group.map(AsRef::as_ref), snapshot.busy)
                {
                    agent.change_group(action);
                }
                if matches!(&snapshot.status, Some(Ok(_))) {
                    extensions.toolbar(ui, plugins, deck);
                }
            });
        });
    });

    egui::CentralPanel::default().show(ctx, |ui| {
        let report = snapshot.status.as_ref().and_then(|r| r.as_ref().ok());
        tsunagi_ui::widgets::menu_row(ui, |ui| {
            crate::profiles::devices(ui, snapshot, |a| agent.change_group(a));
            tsunagi_ui::widgets::row_start(ui, |ui| {
                let Some(report) = report else {
                    ui.add_enabled(false, egui::Button::new(icon::DESKTOP_TOWER).small())
                        .on_disabled_hover_text("Connect to the agent to view this device");
                    return;
                };
                let mut hostname = report.hostname.chars().take(12).collect::<String>();
                if hostname.len() < report.hostname.len() {
                    hostname.push('…');
                }
                ui.menu_button(format!("{} {hostname}", icon::DESKTOP_TOWER), |ui| {
                    ui.set_width(220.);
                    ui.label(&report.hostname);
                    if ui
                        .button("Copy device ID")
                        .on_hover_text(&report.endpoint_id)
                        .clicked()
                    {
                        ui.ctx().copy_text(report.endpoint_id.clone());
                        ui.close_menu();
                    }
                    if let Some(name) = &mut state.host_edit {
                        let field = ui.text_edit_singleline(name);
                        let enter =
                            field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        if !name.trim().is_empty()
                            && (enter || ui.button("Save hostname").clicked())
                        {
                            agent.send(tsunagi_ui::client::Command::SetHostname(
                                name.trim().to_owned(),
                            ));
                            state.host_edit = None;
                            ui.close_menu();
                        }
                    } else if ui.button("Rename device…").clicked() {
                        state.host_edit = Some(report.hostname.clone());
                    }
                })
                .response
                .on_hover_text(format!("{}\nDevice identity and hostname", report.hostname));
            });
        });
        ui.separator();
        match &snapshot.status {
            None => {
                ui.add_space(8.0);
                ui.label("Connecting to the agent…");
            }
            Some(Err(error)) => {
                ui.weak("Agent offline")
                    .on_hover_text(format!("{}\n{error}", agent.socket().display()));
            }
            Some(Ok(report)) => {
                let fit = egui::Id::new("initial home height");
                if !ctx.data(|d| d.get_temp::<bool>(fit).unwrap_or_default()) {
                    let pitch = ui.text_style_height(&egui::TextStyle::Heading).max(30.)
                        + 10.
                        + 2. * ui.spacing().item_spacing.y;
                    let h = home_height(
                        ui.cursor().top() + 36.,
                        pitch.max(64.),
                        ctx.input(|i| i.viewport().monitor_size.map(|s| s.y)),
                    );
                    ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(egui::vec2(
                        ctx.screen_rect().width(),
                        h,
                    )));
                    ctx.data_mut(|d| d.insert_temp(fit, true));
                }
                let (view, error) = if plugins.airs {
                    agent.ai.catalog(ctx, profile.as_deref())
                } else {
                    (None, None)
                };
                let mut draw = |ctx: &egui::Context, screen: &tsunagi_ui::deck::Screen| {
                    agent
                        .ai
                        .plugin_screen(ctx, screen, profile.as_deref(), chat)
                };
                let mut airs = tsunagi_ui::airs::Panel {
                    view: view.as_deref(),
                    unavailable: access.as_ref().err().map(String::as_str),
                    error: error.as_deref(),
                    draw: &mut draw,
                };
                let mut vpn = tsunagi_ui::vpn::Panel {
                    client: agent,
                    state,
                    report,
                    traffic,
                    snapshot,
                    platform: &mut |action| {
                        if let tsunagi_ui::vpn::PlatformAction::Monitor(ctx) = action {
                            monitor
                                .get_or_insert_with(|| {
                                    crate::monitor::Monitor::new(runtime, agent.socket())
                                })
                                .show(ctx, snapshot);
                        }
                    },
                    offer_exit: true,
                };
                let mut renshi = agent.renshi.as_ref().map(|client| crate::renshi::Panel {
                    client,
                    agent,
                    snapshot,
                });
                let mut extensions = extensions.mounted(plugins, &mut airs, &mut vpn);
                if let Some(panel) = &mut renshi {
                    extensions.insert(0, panel);
                }
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| deck.home(ui, &mut extensions));
                deck.windows(ctx, false, &mut extensions);
                if !deck.contains("vpn", "monitor") {
                    *monitor = None;
                }
                if !deck.contains("airs", "chat") {
                    *chat = None;
                }
            }
        }
    });

    devices::confirm_exit(ctx, agent, &mut state.exit_confirm, None);
    agent.show_notices(ctx);
}
