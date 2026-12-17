//! About the mesh, the local device and its compiled-in plugins.
use crate::{Extensions, client::Snapshot, widgets};
use tsunagi::identity::DeviceGroup;
use tsunagi::ipc::{PrivilegeReport, StatusReport};

const REPOSITORY: &str = env!("CARGO_PKG_REPOSITORY");
const VERSION: &str = env!("CARGO_PKG_VERSION");
const PACKAGES: &str = include_str!(concat!(env!("OUT_DIR"), "/dependencies.txt"));

/// Show the same device, roster and plugin information on desktop and Android.
pub fn show(
    ctx: &egui::Context,
    socket: Option<&std::path::Path>,
    snapshot: &Snapshot,
    extensions: &Extensions,
) {
    egui::CentralPanel::default().show(ctx, |ui| {
        egui::ScrollArea::vertical()
            .id_salt("about")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.heading("Tsunagi");
                    ui.weak(VERSION);
                });
                ui.label("Pair your devices to create a private mesh. They sync plugin settings over direct or relayed connections.");
                ui.separator();

                let report = snapshot.status.as_ref().and_then(|r| r.as_deref().ok());
                let group = report.and_then(|_| snapshot.group.as_ref()?.as_deref().ok());
                device_section(ui, snapshot, group);
                ui.separator();
                ui.strong("Plugins on this device");
                for (plugin, enabled) in extensions.inventory(group.map(|g| g.plugins)) {
                    ui.add_space(3.0);
                    ui.horizontal(|ui| {
                        ui.strong(plugin.name);
                        if let Some(enabled) = enabled {
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if enabled {
                                    ui.label("Enabled");
                                } else {
                                    ui.weak("Disabled");
                                }
                            });
                        }
                    });
                    ui.small(plugin.description);
                }
                for name in extensions.missing() {
                    crate::pairing::missing(ui, name, &format!("Requires the {name} plugin"));
                }
                if extensions.has_renshi() { ui.strong("Renshi"); }
                if group.is_none() {
                    ui.weak("Plugin status unavailable");
                }
                ui.separator();
                ui.collapsing("Technical details", |ui| details(ui, socket, report));
                dependencies(ui);
                ui.horizontal_wrapped(|ui| {
                    ui.hyperlink_to("Source code", REPOSITORY);
                    ui.weak(env!("CARGO_PKG_LICENSE")).on_hover_text("AB <tsunagi@hexor.cy>");
                });
            });
    });
}

fn device_section(ui: &mut egui::Ui, snapshot: &Snapshot, group: Option<&DeviceGroup>) {
    ui.strong("This device");
    match &snapshot.status {
        Some(Ok(report)) => {
            ui.horizontal_wrapped(|ui| {
                ui.label(&report.hostname);
                ui.weak("Agent running");
            });
            if !report.endpoint_id.is_empty() {
                identity(ui, "Device key", &report.endpoint_id);
            }
            ui.add_space(5.0);
            ui.strong("My devices");
            if let Some(group) = group {
                group_summary(ui, group);
            } else if let Some(Err(error)) = &snapshot.group {
                crate::widgets::hint(ui.weak("Group information unavailable"), error);
            } else {
                ui.weak("Reading device group…");
            }
        }
        Some(Err(error)) => {
            ui.label("Agent unavailable");
            ui.add(egui::Label::new(egui::RichText::new(error).small().weak()).wrap());
        }
        None => {
            ui.weak("Connecting to the agent…");
        }
    }
}

fn identity(ui: &mut egui::Ui, label: &str, key: &str) {
    ui.horizontal_wrapped(|ui| {
        ui.weak(label);
        widgets::copy_field(ui, &widgets::short(key), key);
    });
}

fn group_summary(ui: &mut egui::Ui, group: &DeviceGroup) {
    if group.members.is_empty() {
        ui.label("This device only");
    } else {
        let online = 1 + group.members.iter().filter(|d| d.online).count();
        ui.label(format!(
            "{online} of {} devices online",
            1 + group.members.len()
        ));
    }
    if !group.identity.is_empty() {
        identity(ui, "Group ID", &group.identity);
    }
}

fn details(ui: &mut egui::Ui, socket: Option<&std::path::Path>, report: Option<&StatusReport>) {
    let mode = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    let field = |ui: &mut egui::Ui, label: &str, value: &str| {
        if !value.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.weak(label);
                ui.add(egui::Label::new(value).wrap().selectable(true));
            });
        }
    };
    field(
        ui,
        "Client",
        &format!(
            "{VERSION} · {} {} · {mode}",
            std::env::consts::OS,
            std::env::consts::ARCH
        ),
    );
    if let Some(path) = socket {
        field(ui, "Control socket", &path.to_string_lossy());
    }
    if let Some(r) = report {
        field(ui, "Agent version", &r.version);
        field(ui, "Executable", &r.program);
        field(ui, "State directory", &r.state_dir);
        field(ui, "Cache directory", &r.cache_dir);
        field(
            ui,
            "Local cache",
            if r.cache_healthy {
                "Available"
            } else {
                "Unavailable"
            },
        );
        field(ui, "Listening on", &r.bound_sockets.join(", "));
        field(ui, "VPN transports", &r.protocols.join(", "));
        field(
            ui,
            "VPN interface",
            match &r.privilege {
                PrivilegeReport::Unknown => "Unknown",
                PrivilegeReport::Available => "Available",
                PrivilegeReport::Missing(_) => "Missing privileges",
                PrivilegeReport::Unsupported => "Unsupported on this platform",
            },
        );
    }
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
