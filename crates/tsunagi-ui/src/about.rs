//! The About window: what this software is, and what it is talking to.
//!
//! Agent metrics are read from the live report. The agent
//! half is whatever the agent says about itself, so a client and an agent that
//! are not the same build show up as such.

use tsunagi::ipc::{PrivilegeReport, StatusReport};

use crate::client::Snapshot;
use crate::{format, widgets};
use egui_phosphor::regular as icon;

const REPOSITORY: &str = env!("CARGO_PKG_REPOSITORY");
const AUTHOR: &str = "AB <tsunagi@hexor.cy>";
const VERSION: &str = env!("CARGO_PKG_VERSION");

const PACKAGES: &str = include_str!(concat!(env!("OUT_DIR"), "/dependencies.txt"));

/// Provider and model routes positively observed for the active profile.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AirsStatus {
    /// There is an owner configuration or a usable shared text route.
    pub chat_available: bool,
    /// Distinct available endpoint routes.
    pub endpoints: usize,
    /// Available text model routes.
    pub models: usize,
    /// Endpoints operated by paired devices of this profile or this machine.
    pub owned: usize,
}
/// Owned endpoints remain configurable when offline. A shared endpoint must offer text.
pub fn chat_available(view: &tsunagi_ai::Snapshot) -> bool {
    !view.mine.is_empty()
        || view
            .rows
            .iter()
            .any(|r| r.online && r.models.iter().any(|m| m.kind == "llm"))
}
impl From<&tsunagi_ai::Snapshot> for AirsStatus {
    fn from(view: &tsunagi_ai::Snapshot) -> Self {
        let mut routes = std::collections::BTreeMap::new();
        for (r, own) in view
            .rows
            .iter()
            .map(|r| (r, false))
            .chain(view.mine.iter().map(|r| (r, true)))
        {
            if r.online && !r.models.is_empty() {
                routes.insert(
                    (&r.peer, &r.id),
                    (own, r.models.iter().filter(|m| m.kind == "llm").count()),
                );
            }
        }
        Self {
            chat_available: chat_available(view),
            endpoints: routes.len(),
            models: routes.values().map(|(_, n)| *n).sum(),
            owned: routes.values().filter(|(o, _)| *o).count(),
        }
    }
}
/// Render the same compact status dashboard on both platforms.
pub fn show(
    ctx: &egui::Context,
    socket: Option<&std::path::Path>,
    snapshot: &Snapshot,
    airs: Option<AirsStatus>,
) {
    egui::CentralPanel::default().show(ctx, |ui| {
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let report = snapshot.status.as_ref().and_then(|r| r.as_ref().ok());
                ui.horizontal_wrapped(|ui| {
                    ui.heading("Tsunagi");
                    ui.weak(VERSION).on_hover_text(format!(
                        "Client · {} {}",
                        std::env::consts::OS,
                        std::env::consts::ARCH
                    ));
                    if let Some(report) = report {
                        let online = egui::Color32::from_rgb(74, 172, 111);
                        ui.colored_label(online, format!("● {}", report.hostname))
                            .on_hover_text(format!(
                                "Connected · agent {}\n{}",
                                report.version, report.endpoint_id
                            ));
                    } else if let Some(Err(error)) = &snapshot.status {
                        ui.colored_label(ui.visuals().error_fg_color, "● Offline")
                            .on_hover_text(error);
                    } else {
                        ui.spinner();
                        ui.weak("Connecting…");
                    }
                });
                ui.separator();
                if let Some(report) = report {
                    metrics(ui, report, airs);
                    if !report.networks.is_empty() {
                        ui.collapsing(format!("Networks · {}", report.networks.len()), |ui| {
                            network_rows(ui, report)
                        });
                    }
                    let socket = socket.map(|p| p.to_string_lossy());
                    ui.collapsing("Agent details", |ui| {
                        agent_table(ui, socket.as_deref(), report)
                    });
                } else if let Some(socket) = socket {
                    ui.weak(socket.display().to_string());
                }
                ui.collapsing("Client build", |ui| {
                    ui.horizontal_wrapped(|ui| {
                        let mode = if cfg!(debug_assertions) {
                            "debug"
                        } else {
                            "release"
                        };
                        ui.label(format!(
                            "{} · {} · {mode}",
                            std::env::consts::OS,
                            std::env::consts::ARCH
                        ));
                        ui.hyperlink_to("Source", REPOSITORY)
                            .on_hover_text(REPOSITORY);
                        ui.weak(env!("CARGO_PKG_LICENSE")).on_hover_text(AUTHOR);
                    });
                });
                dependencies(ui);
            });
    });
}

fn metrics(ui: &mut egui::Ui, report: &StatusReport, airs: Option<AirsStatus>) {
    let peers: std::collections::BTreeSet<_> = report
        .networks
        .iter()
        .flat_map(|n| n.peers.iter().map(|p| &p.endpoint_id))
        .collect();
    let active = report.networks.iter().filter(|n| n.active).count();
    let endpoints = airs.map_or_else(|| "…".into(), |a| a.endpoints.to_string());
    let models = airs.map_or_else(|| "…".into(), |a| a.models.to_string());
    let info = airs.map_or_else(
        || "Reading the active profile catalog".into(),
        |a| {
            format!(
                "{} profile-owned · {} shared\n{} available model routes",
                a.owned,
                a.endpoints - a.owned,
                a.models
            )
        },
    );
    ui.horizontal_wrapped(|ui| {
        metric(
            ui,
            icon::GRAPH,
            "Networks",
            format!("{active}/{}", report.networks.len()),
            "Active / configured networks",
        );
        metric(
            ui,
            icon::DEVICES,
            "Peers",
            peers.len().to_string(),
            "Distinct authenticated devices currently connected",
        );
        metric(ui, icon::CHAT_CIRCLE_TEXT, "Airs", endpoints, &info);
        metric(
            ui,
            icon::CUBE,
            "Models",
            models,
            "Available text model routes in this profile",
        );
    });
}

fn network_rows(ui: &mut egui::Ui, report: &StatusReport) {
    for net in &report.networks {
        ui.horizontal_wrapped(|ui| {
            let marker = if net.active { "●" } else { "○" };
            ui.label(format!("{marker} {}", net.name))
                .on_hover_text(&net.network_id);
            ui.weak(format!("{} peers", net.peers.len()))
                .on_hover_text(format!(
                    "{} known members · {} discovery candidates\n{} forwarded datagrams",
                    net.members.len(),
                    net.candidates,
                    net.relay_forwarded
                ));
        });
    }
}
fn metric(ui: &mut egui::Ui, glyph: &str, label: &str, value: String, tip: &str) {
    egui::Frame::group(ui.style())
        .inner_margin(egui::Margin::symmetric(8, 4))
        .show(ui, |ui| {
            ui.vertical(|ui| {
                ui.small(format!("{glyph} {label}"));
                ui.strong(value);
            });
        })
        .response
        .on_hover_text(tip);
}
fn dependencies(ui: &mut egui::Ui) {
    use std::sync::LazyLock;
    static LIST: LazyLock<Vec<&str>> = LazyLock::new(|| PACKAGES.lines().collect());
    ui.collapsing(format!("Dependencies · {}", LIST.len()), |ui| {
        ui.small("Cargo.lock · all workspace targets");
        let id = ui.make_persistent_id("dependency search");
        let mut query = ui
            .data_mut(|d| d.get_temp::<String>(id))
            .unwrap_or_default();
        if ui
            .add(egui::TextEdit::singleline(&mut query).hint_text("Find package"))
            .changed()
        {
            ui.data_mut(|d| d.insert_temp(id, query.clone()));
        }
        let query = query.to_ascii_lowercase();
        let rows: Vec<_> = LIST.iter().filter(|s| s.contains(&query)).collect();
        egui::ScrollArea::vertical()
            .id_salt("dependency rows")
            .max_height(190.)
            .show_rows(
                ui,
                ui.text_style_height(&egui::TextStyle::Small),
                rows.len(),
                |ui, range| {
                    for index in range {
                        if let Some((name, version)) = rows[index].split_once(' ') {
                            ui.horizontal(|ui| {
                                ui.small(name);
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.monospace(version);
                                    },
                                );
                            });
                        }
                    }
                },
            );
    });
    ui.collapsing("Font licenses", |ui| {
        for (name, license) in [
            (
                "Noto Sans, Armenian and Georgian",
                include_str!("../../tsunagi-ui-kit/fonts/NotoSans-OFL.txt"),
            ),
            (
                "Noto Sans CJK",
                include_str!("../../tsunagi-ui-kit/fonts/NotoSansCJK-OFL.txt"),
            ),
            (
                "Noto Symbols 2",
                include_str!("../../tsunagi-ui-kit/fonts/NotoSansSymbols2-OFL.txt"),
            ),
            (
                "Noto Emoji",
                include_str!("../../tsunagi-ui-kit/fonts/NotoEmoji-OFL.txt"),
            ),
            (
                "Source Sans Pro",
                include_str!("../../tsunagi-ui-kit/fonts/OFL.txt"),
            ),
        ] {
            ui.collapsing(name, |ui| {
                ui.add(egui::Label::new(license).wrap());
            });
        }
    });
}
fn agent_table(ui: &mut egui::Ui, socket: Option<&str>, report: &StatusReport) {
    grid(ui, "about agent", |ui| {
        if let Some(socket) = socket {
            row(ui, "socket", |ui| format::copy_field(ui, socket, socket));
        }
        row(ui, "state", |ui| {
            ui.colored_label(egui::Color32::from_rgb(0x3c, 0xb0, 0x4a), "connected");
        });
        row(ui, "version", |ui| {
            if report.version.is_empty() {
                ui.weak("unknown");
            } else if report.version == VERSION {
                ui.label(&report.version);
            } else {
                ui.colored_label(
                    egui::Color32::from_rgb(0xd8, 0x9a, 0x2a),
                    format!("{} (client is {VERSION})", report.version),
                );
            }
        });
        if !report.protocols.is_empty() {
            row(ui, "protocols", |ui| {
                ui.label(report.protocols.join(" · "));
            });
        }
        row(ui, "endpoint id", |ui| {
            format::copy_field(ui, &format::short(&report.endpoint_id), &report.endpoint_id);
        });
        row(ui, "hostname", |ui| {
            ui.label(&report.hostname);
        });
        if !report.program.is_empty() {
            row(ui, "binary", |ui| {
                format::copy_field(ui, &report.program, &report.program);
            });
        }
        if !report.state_dir.is_empty() {
            row(ui, "state dir", |ui| {
                format::copy_field(ui, &report.state_dir, &report.state_dir);
            });
            row(ui, "cache dir", |ui| {
                format::copy_field(ui, &report.cache_dir, &report.cache_dir);
            });
        }
        row(ui, "interface", |ui| match &report.privilege {
            PrivilegeReport::Unknown => {
                ui.weak("unknown");
            }
            PrivilegeReport::Available => {
                ui.label(if socket.is_some() {
                    "available"
                } else {
                    "Android foreground service"
                });
            }
            PrivilegeReport::Missing(_) => {
                ui.colored_label(egui::Color32::from_rgb(0xd8, 0x9a, 0x2a), "no privileges");
            }
            PrivilegeReport::Unsupported => {
                ui.label("not supported on this platform");
            }
        });
        row(ui, "cache", |ui| {
            ui.label(if report.cache_healthy {
                "usable"
            } else {
                "unavailable"
            });
        });
        row(ui, "listening", |ui| {
            ui.label(report.bound_sockets.join(", "));
        });
    });
}

fn grid(ui: &mut egui::Ui, id: &str, add: impl FnOnce(&mut egui::Ui)) {
    egui::Grid::new(id)
        .num_columns(2)
        .spacing([12.0, 3.0])
        .show(ui, add);
}

/// One label/value line of a table.
fn row(ui: &mut egui::Ui, label: &str, value: impl FnOnce(&mut egui::Ui)) {
    match label {
        "repository" => widgets::field(ui, icon::GITHUB_LOGO, "", "Source code repository"),
        "license" => widgets::field(ui, icon::SCALES, "", "Software license"),
        "build" => widgets::field(
            ui,
            icon::CPU,
            "Build",
            "Platform, architecture and build profile",
        ),
        "version" => widgets::field(ui, icon::TAG, "Version", "Tsunagi Agent software version"),
        "endpoint id" => widgets::field(ui, icon::FINGERPRINT, "", "Device endpoint ID"),
        _ => {
            ui.weak(label);
        }
    }
    value(ui);
    ui.end_row();
}
