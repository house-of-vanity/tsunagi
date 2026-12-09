//! Device management for the desktop profile menu and Android pairing screen.
use egui_phosphor::regular as icon;
use tsunagi::identity::{DeviceGroup, GroupAction, GroupDevice};
use tsunagi::iroh_types::EndpointId;

/// Roster actions and pairing form shared by both clients.
#[derive(Clone, Default)]
pub struct GroupMenu {
    unlink: Option<EndpointId>,
    /// State of code entry and camera or clipboard requests.
    pub pairing: super::Form,
    rotate: bool,
    networks: std::collections::BTreeSet<tsunagi::NetworkId>,
    leave: bool,
}

fn name(ui: &mut egui::Ui, device: &GroupDevice) {
    let id = device.id.to_string();
    let short = &id[..10];
    let label = if device.name.is_empty() {
        short
    } else {
        &device.name
    };
    ui.add(egui::Label::new(label).truncate())
        .on_hover_text(format!("{label}\n{id}"));
}

impl GroupMenu {
    /// Render device membership, invitation and revocation controls.
    pub fn contents(&mut self, ui: &mut egui::Ui, group: &DeviceGroup) -> Option<GroupAction> {
        if self
            .unlink
            .is_some_and(|id| !group.members.iter().any(|d| d.id == id))
        {
            self.unlink = None;
        }
        ui.horizontal(|ui| {
            ui.label(format!(
                "{} My devices · {}",
                icon::DEVICES,
                group.members.len() + 1
            ));
        });
        let mut action = self.pairing.show(
            ui,
            group,
            ui.ctx().os() == egui::os::OperatingSystem::Android,
        );
        for device in &group.members {
            ui.horizontal(|ui| {
                let color = if device.online {
                    egui::Color32::from_rgb(60, 176, 74)
                } else {
                    ui.visuals().weak_text_color()
                };
                ui.colored_label(color, "●")
                    .on_hover_text(if device.online { "Online" } else { "Offline" });
                name(ui, device);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .small_button(icon::LINK_BREAK)
                        .on_hover_text("Unlink device")
                        .clicked()
                    {
                        self.unlink = Some(device.id);
                        self.rotate = false;
                        self.networks.clear();
                    }
                });
            });
            if self.unlink == Some(device.id) {
                ui.label(egui::RichText::new("Stop syncing with this device?").small());
                if !group.networks.is_empty() {
                    ui.checkbox(&mut self.rotate, "Also replace network keys");
                    if self.rotate {
                        ui.label(egui::RichText::new("Selected networks get a new ID and secret. Other devices outside this group must join again.").small());
                        for (id, name) in &group.networks {
                            let mut on = self.networks.contains(id);
                            if ui
                                .checkbox(&mut on, format!("{} · {}", name, &id.to_string()[..7]))
                                .on_hover_text(id.to_string())
                                .changed()
                            {
                                if on {
                                    self.networks.insert(*id);
                                } else {
                                    self.networks.remove(id);
                                }
                            }
                        }
                    }
                }
                ui.horizontal(|ui| {
                    if ui.small_button("Cancel").clicked() {
                        self.unlink = None;
                    }
                    if ui
                        .add_enabled(
                            !self.rotate || !self.networks.is_empty(),
                            egui::Button::new(if self.rotate {
                                "Unlink and replace keys"
                            } else {
                                "Unlink"
                            })
                            .small(),
                        )
                        .clicked()
                    {
                        action = Some(if self.rotate {
                            GroupAction::Revoke(device.id, self.networks.iter().copied().collect())
                        } else {
                            GroupAction::Unlink(device.id)
                        });
                        self.unlink = None;
                    }
                });
            }
        }
        if !group.members.is_empty()
            && ui
                .small_button(if self.leave {
                    "Confirm leave"
                } else {
                    "Leave group…"
                })
                .clicked()
        {
            if self.leave {
                action = Some(GroupAction::Leave);
            }
            self.leave = !self.leave;
        }
        if self.leave && ui.small_button("Stay in group").clicked() {
            self.leave = false;
        }
        action
    }
}
