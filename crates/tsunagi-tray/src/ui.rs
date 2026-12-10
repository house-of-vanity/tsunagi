//! The main window: a compact overview. Per-network detail (the full peer
//! table with inline plots) lives in a separate devices window (see
//! [`crate::devices`]), opened from each tile.
//!
//! Pure rendering: state comes from the snapshot and the traffic sampler, a
//! change to a switch or button sends a [`tsunagi_ui::client::Command`] to the worker, and local UI
//! state (the join form, the unit toggle, which devices windows are open, an
//! in-progress hostname edit) lives in [`UiState`].

pub(crate) use tsunagi_ui::home::UiState;
use tsunagi_ui::home::{draw_join, draw_network};

use eframe::egui;
use egui_phosphor::regular as icon;

use crate::agent::{AgentClient, Snapshot};
use crate::devices;
use crate::stats::Traffic;

pub(super) fn home_height(rows: usize, chrome: f32, pitch: f32, screen: Option<f32>) -> f32 {
    let limit = screen.map_or(650., |h| h - 80.).max(144.);
    (chrome + rows.clamp(1, 12) as f32 * pitch).clamp(144., limit)
}

/// Draws the main window.
pub(crate) fn draw(
    ctx: &egui::Context,
    agent: &AgentClient,
    state: &mut UiState,
    snapshot: &Snapshot,
    traffic: &Traffic,
) {
    let profile = snapshot
        .profiles
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .map(|p| p.active.to_string());
    let access = agent.ai.access(profile.as_deref());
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
                if matches!(&snapshot.status, Some(Ok(_)))
                    && tsunagi_ui::widgets::icon_button(ui, icon::PULSE, "Traffic monitor")
                        .clicked()
                {
                    state.monitor_open = true;
                }
                if snapshot.busy {
                    ui.add(egui::Spinner::new());
                }
                ui.separator();
                ui.menu_button(icon::PLUS, |ui| {
                    ui.set_width(238.);
                    egui::ScrollArea::vertical()
                        .max_height((ctx.screen_rect().height() - 38.).max(60.))
                        .show(ui, |ui| {
                            if draw_join(ui, agent, &mut state.join) {
                                ui.close_menu();
                            }
                            ui.separator();
                            if let Some(profile) = &profile
                                && ui.button("Configure AI endpoints…").clicked()
                            {
                                agent.ai.manage(&format!("profile.{profile}"));
                                ui.close_menu();
                            }
                        });
                })
                .response
                .on_hover_text("Join or create a network");
            });
        });
        if tsunagi_ui::widgets::airs_launcher(ui, access.as_ref().err().map(String::as_str))
            .clicked()
            && let Err(error) = crate::tray::open_chat()
        {
            agent.notify(Err(error));
        }
    });

    egui::CentralPanel::default().show(ctx, |ui| {
        let report = snapshot.status.as_ref().and_then(|r| r.as_ref().ok());
        tsunagi_ui::widgets::menu_row(ui, |ui| {
            if let Some(p) = &profile {
                agent.ai.profile_card(ui, &format!("profile.{p}"), &access);
            } else {
                ui.add_enabled(false, egui::Button::new(icon::CPU).small())
                    .on_disabled_hover_text("Connect to a profile to manage AI endpoints");
            }
            if let Some(action) = crate::profiles::selector(ui, snapshot, |a| agent.change_group(a))
            {
                agent.change_profile(action);
            }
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
                        report.networks.len(),
                        ui.cursor().top() + 8.,
                        pitch,
                        ctx.input(|i| i.viewport().monitor_size.map(|s| s.y)),
                    );
                    ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(egui::vec2(
                        ctx.screen_rect().width(),
                        h,
                    )));
                    ctx.data_mut(|d| d.insert_temp(fit, true));
                }
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if report.networks.is_empty() {
                            ui.add_space(6.0);
                            ui.weak("No networks yet. Use + to join or create one.");
                        }
                        for network in &report.networks {
                            draw_network(ui, agent, state, traffic, network, report, true);
                        }
                    });
            }
        }
    });

    devices::confirm_exit(ctx, agent, &mut state.exit_confirm, None);
    agent.show_notices(ctx);
}
