//! Device management in a bounded panel shared by desktop and Android.
use crate::widgets::{hint, menu_icon, menu_row, row_start};
use egui::{Label, RichText, Ui};
use egui_phosphor::regular as icon;
use std::collections::BTreeSet;
use tsunagi::NetworkId;
use tsunagi::identity::{DeviceGroup, GroupAction, GroupDevice, GroupInvite};
use tsunagi::iroh_types::EndpointId;

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Page {
    #[default]
    Devices,
    Invite,
    Code,
    Enter,
    Review(EndpointId, [u8; 16]),
    Unlink(EndpointId),
    Networks(EndpointId),
    Leave,
}

/// Current device-management view and its temporary selection.
#[derive(Clone, Default)]
pub struct GroupMenu {
    page: Page,
    /// State of code entry and camera or clipboard requests.
    pub pairing: super::Form,
    networks: BTreeSet<NetworkId>,
    reveal_code: bool,
    waiting: Option<std::time::Instant>,
}

fn name(device: &GroupDevice) -> String {
    if device.name.is_empty() {
        device.id.to_string()[..10].to_owned()
    } else {
        device.name.clone()
    }
}

fn identity(ui: &mut Ui, device: &GroupDevice) {
    hint(
        ui.add(Label::new(name(device)).truncate()),
        &format!("{}\n{}", name(device), device.id),
    );
}

fn status(ui: &mut Ui, online: bool) {
    let (rect, r) = ui.allocate_exact_size(egui::vec2(12., 14.), egui::Sense::hover());
    let color = if online {
        egui::Color32::from_rgb(63, 180, 90)
    } else {
        ui.visuals().weak_text_color()
    };
    ui.painter().circle_filled(rect.center(), 3., color);
    hint(r, if online { "Online" } else { "Offline" });
}

fn heading(ui: &mut Ui, glyph: &str, title: &str) {
    row_start(ui, |ui| {
        ui.weak(glyph);
        ui.add(Label::new(RichText::new(title).strong()).truncate());
    });
}

fn warning(ui: &mut Ui, title: &str, detail: &str) {
    hint(
        ui.add(Label::new(RichText::new(title).small()).truncate()),
        detail,
    );
}

impl GroupMenu {
    /// Open code entry for review. A paired device will show its existing group.
    pub fn enter_code(&mut self, code: &str) {
        self.page = Page::Enter;
        self.pairing = Default::default();
        if !code.is_empty() {
            self.pairing.receive(code);
        }
    }

    /// Switch pages in place. The number of visible rows depends on the roster,
    /// so entering a code or reviewing a destructive action never shifts the menu.
    pub fn contents(&mut self, ui: &mut Ui, group: &DeviceGroup) -> Option<GroupAction> {
        self.contents_for(ui, group, Default::default())
    }

    /// Restrict new subscriptions to the installed platform plugins.
    pub fn contents_for(
        &mut self,
        ui: &mut Ui,
        group: &DeviceGroup,
        installed: tsunagi::identity::Plugins,
    ) -> Option<GroupAction> {
        self.pairing.plugins = self.pairing.plugins.available(installed);
        let find_device = |id| group.members.iter().find(|d| d.id == id);
        let find_invite = |id, nonce| {
            group
                .invites
                .iter()
                .find(|i| i.device.id == id && i.nonce == nonce && i.incoming)
        };
        self.page = match self.page {
            Page::Devices if self.reveal_code && group.code.is_some() => {
                if group
                    .code
                    .as_ref()
                    .is_some_and(|(code, _)| code.is_invitation())
                {
                    super::open_qr(ui.ctx());
                }
                Page::Code
            }
            Page::Invite if group.code.is_some() => Page::Code,
            Page::Code if group.code.is_none() => Page::Devices,
            Page::Enter if !group.members.is_empty() => Page::Devices,
            Page::Leave if group.members.is_empty() => Page::Devices,
            Page::Unlink(id) | Page::Networks(id) if find_device(id).is_none() => Page::Devices,
            Page::Review(id, nonce) if find_invite(id, nonce).is_none() => Page::Devices,
            page => page,
        };
        if self.page != Page::Devices {
            self.reveal_code = false;
        }
        let page = self.page;
        let mut action = None;
        self.header(ui, group, page, &mut action);

        let mobile = ui.ctx().os() == egui::os::OperatingSystem::Android;
        let slots = (1 + group.members.len() + group.invites.len()).clamp(
            if matches!(page, Page::Invite | Page::Enter | Page::Review(..)) {
                2
            } else {
                1
            },
            if mobile { 8 } else { 3 },
        );
        let row = ui.spacing().interact_size.y;
        let gap = ui.spacing().item_spacing.y;
        let height = slots as f32 * (row + gap) - gap;
        egui::ScrollArea::vertical()
            .id_salt(("group-body", std::mem::discriminant(&page)))
            .auto_shrink([false, false])
            .min_scrolled_height(height)
            .max_height(height)
            .show(ui, |ui| {
                self.body(ui, group, page, mobile, installed, &mut action)
            });
        action
    }

    fn header(
        &mut self,
        ui: &mut Ui,
        group: &DeviceGroup,
        page: Page,
        action: &mut Option<GroupAction>,
    ) {
        menu_row(ui, |ui| {
            if page != Page::Devices && menu_icon(ui, icon::ARROW_LEFT, "Back").clicked() {
                self.page = if let Page::Networks(id) = page {
                    Page::Unlink(id)
                } else {
                    Page::Devices
                };
                self.pairing = Default::default();
                self.networks.clear();
            }
            match page {
                Page::Devices => {
                    if group.members.is_empty() && ui.small_button("Enter code").clicked() {
                        self.page = Page::Enter;
                        self.pairing = super::Form {
                            focus: true,
                            ..Default::default()
                        };
                    }
                    if hint(
                        ui.small_button("Invite"),
                        "Pair by short code, QR or clipboard",
                    )
                    .clicked()
                    {
                        self.page = if group.code.is_some() {
                            Page::Code
                        } else {
                            Page::Invite
                        };
                    }
                    heading(
                        ui,
                        icon::DEVICES,
                        &format!("My devices · {}", group.members.len() + 1),
                    );
                }
                Page::Invite => heading(ui, icon::USER_PLUS, "Pair device"),
                Page::Code => {
                    if menu_icon(ui, icon::QR_CODE, "Show QR").clicked() {
                        super::open_qr(ui.ctx());
                    }
                    if let Some((code, expires)) = &group.code {
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        let left = expires.saturating_sub(now);
                        let label =
                            format!("{}:{:02} {}", left / 60, left % 60, icon::ARROW_CLOCKWISE);
                        let button = ui.add(egui::Button::new(label).small().frame(false));
                        button.widget_info(|| {
                            egui::WidgetInfo::labeled(
                                egui::WidgetType::Button,
                                true,
                                "Invalidate pairing code",
                            )
                        });
                        if hint(button, "Invalidate this code").clicked() {
                            *action = Some(GroupAction::CancelCode);
                            self.page = Page::Devices;
                        }
                        row_start(ui, |ui| {
                            ui.strong(if code.is_invitation() {
                                "Invitation"
                            } else {
                                "Short code"
                            });
                        });
                    }
                }
                Page::Enter => {
                    if let Some(error) = &self.pairing.error {
                        let label = ui.add(
                            Label::new(
                                RichText::new("Invalid code").color(ui.visuals().error_fg_color),
                            )
                            .truncate(),
                        );
                        hint(label, error);
                    }
                    heading(ui, icon::KEY, "Enter code");
                }
                Page::Review(_, _) => heading(ui, icon::USER_PLUS, "Join group?"),
                Page::Unlink(_) => heading(ui, icon::LINK_BREAK, "Unlink device?"),
                Page::Networks(id) => {
                    let allowed: Vec<_> = group
                        .networks
                        .iter()
                        .map(|(net, _)| *net)
                        .filter(|net| self.networks.contains(net))
                        .collect();
                    if ui
                        .add_enabled(!allowed.is_empty(), egui::Button::new("Revoke").small())
                        .clicked()
                    {
                        *action = Some(GroupAction::Revoke(id, allowed));
                        self.page = Page::Devices;
                    }
                    heading(ui, icon::KEY, "Revoke access");
                }
                Page::Leave => heading(ui, icon::SIGN_OUT, "Leave group?"),
            }
        });
    }

    fn body(
        &mut self,
        ui: &mut Ui,
        group: &DeviceGroup,
        page: Page,
        mobile: bool,
        installed: tsunagi::identity::Plugins,
        action: &mut Option<GroupAction>,
    ) {
        match page {
            Page::Devices => self.roster(ui, group, mobile, action),
            Page::Invite => {
                let ready = group.candidates.iter().any(|peer| peer.online);
                menu_row(ui, |ui| {
                    let short = ui.add_enabled(ready, egui::Button::new("Short code").small());
                    if hint(
                        short,
                        "For a device already visible on your Tsunagi network",
                    )
                    .clicked()
                    {
                        *action = Some(GroupAction::CreateCode);
                    }
                    row_start(ui, |ui| {
                        let label = if ready {
                            "Shared network"
                        } else if group.networks.is_empty() {
                            "No shared network"
                        } else {
                            "No new device online"
                        };
                        ui.add(Label::new(RichText::new(label).small()).truncate());
                    });
                });
                menu_row(ui, |ui| {
                    if ui.small_button("QR or copy").clicked() {
                        *action = Some(GroupAction::CreateInvitation);
                    }
                    row_start(ui, |ui| {
                        ui.small("First connection");
                    });
                });
                if action.is_some() {
                    self.page = Page::Devices;
                    self.reveal_code = true;
                }
            }
            Page::Code => {
                if let Some((code, _)) = &group.code {
                    super::issued(ui, code);
                }
            }
            Page::Enter => {
                ui.horizontal(|ui| {
                    ui.label("Subscribe");
                    for (name, present, subscribed) in [
                        ("VPN", installed.vpn, &mut self.pairing.plugins.vpn),
                        ("Airs", installed.airs, &mut self.pairing.plugins.airs),
                    ] {
                        if present {
                            ui.checkbox(subscribed, name);
                        } else {
                            super::missing(ui, name, &format!("Requires the {name} plugin"));
                        }
                    }
                });
                if let Some(claim) = self.pairing.entry(ui) {
                    *action = Some(claim);
                    self.page = Page::Devices;
                    self.waiting = Some(std::time::Instant::now());
                }
            }
            Page::Review(id, nonce) => {
                if let Some(i) = group
                    .invites
                    .iter()
                    .find(|i| i.device.id == id && i.nonce == nonce && i.incoming)
                {
                    self.review(ui, i, action);
                }
            }
            Page::Unlink(id) => {
                if let Some(d) = group.members.iter().find(|d| d.id == id) {
                    menu_row(ui, |ui| {
                        if ui.small_button("Unlink").clicked() {
                            *action = Some(GroupAction::Unlink(id));
                            self.page = Page::Devices;
                        }
                        row_start(ui, |ui| identity(ui, d));
                    });
                    menu_row(ui, |ui| {
                        if !group.networks.is_empty()
                            && hint(
                                ui.small_button("Revoke access…"),
                                "Unlink and replace keys for selected networks",
                            )
                            .clicked()
                        {
                            self.page = Page::Networks(id);
                        }
                        row_start(ui, |ui| {
                            warning(
                                ui,
                                "Keeps existing keys",
                                "Unlinking stops future synchronization. Replace keys to revoke access to selected networks.",
                            )
                        });
                    });
                }
            }
            Page::Networks(id) => {
                if let Some(device) = group.members.iter().find(|d| d.id == id) {
                    menu_row(ui, |ui| {
                        row_start(ui, |ui| {
                            warning(
                                ui,
                                &format!("{} · Other peers must rejoin", name(device)),
                                "Each selected network receives a new ID and secret. Devices outside this group must rejoin.",
                            );
                        })
                    });
                }
                self.network_choices(ui, group);
            }
            Page::Leave => {
                menu_row(ui, |ui| {
                    if ui.small_button("Leave").clicked() {
                        *action = Some(GroupAction::Leave);
                        self.page = Page::Devices;
                    }
                    row_start(ui, |ui| {
                        warning(
                            ui,
                            "Stop syncing this device",
                            "This device keeps the keys it has already received.",
                        )
                    });
                });
            }
        }
    }

    fn roster(
        &mut self,
        ui: &mut Ui,
        group: &DeviceGroup,
        mobile: bool,
        action: &mut Option<GroupAction>,
    ) {
        for i in &group.invites {
            menu_row(ui, |ui| {
                if menu_icon(
                    ui,
                    icon::X,
                    if i.incoming {
                        "Decline invitation"
                    } else {
                        "Cancel invitation"
                    },
                )
                .clicked()
                {
                    *action = Some(GroupAction::Dismiss(i.device.id, i.nonce));
                }
                if i.incoming && ui.small_button("Review").clicked() {
                    self.page = Page::Review(i.device.id, i.nonce);
                }
                row_start(ui, |ui| {
                    hint(
                        ui.weak(if i.incoming {
                            icon::ENVELOPE
                        } else {
                            icon::CLOCK
                        }),
                        if i.incoming {
                            "Incoming invitation"
                        } else {
                            "Waiting for acceptance"
                        },
                    );
                    identity(ui, &i.device);
                });
            });
        }
        menu_row(ui, |ui| {
            if !group.members.is_empty()
                && menu_icon(ui, icon::SIGN_OUT, "Leave this group").clicked()
            {
                self.page = Page::Leave;
            }
            row_start(ui, |ui| {
                ui.weak(if mobile {
                    icon::DEVICE_MOBILE
                } else {
                    icon::DESKTOP
                });
                if self.waiting.is_some_and(|at| at.elapsed().as_secs() < 8)
                    && group.invites.is_empty()
                    && group.members.is_empty()
                {
                    ui.weak("Waiting for invitation…");
                } else {
                    ui.weak("This device");
                }
            });
        });
        for d in &group.members {
            menu_row(ui, |ui| {
                if menu_icon(ui, icon::LINK_BREAK, "Unlink device").clicked() {
                    self.page = Page::Unlink(d.id);
                    self.networks.clear();
                }
                row_start(ui, |ui| {
                    status(ui, d.online);
                    identity(ui, d);
                });
            });
        }
    }

    fn network_choices(&mut self, ui: &mut Ui, group: &DeviceGroup) {
        for (net, label) in &group.networks {
            let mut checked = self.networks.contains(net);
            let name = if group
                .networks
                .iter()
                .any(|(other, n)| other != net && n == label)
            {
                format!("{label} · {}", &net.to_string()[..7])
            } else {
                label.clone()
            };
            menu_row(ui, |ui| {
                row_start(ui, |ui| {
                    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
                    let check = ui.checkbox(&mut checked, name);
                    if hint(check, &format!("{label}\n{net}")).changed() {
                        if checked {
                            self.networks.insert(*net);
                        } else {
                            self.networks.remove(net);
                        }
                    }
                })
            });
        }
    }

    fn review(&mut self, ui: &mut Ui, invite: &GroupInvite, action: &mut Option<GroupAction>) {
        menu_row(ui, |ui| {
            if ui.small_button("Accept").clicked() {
                *action = Some(GroupAction::Accept(invite.device.id, invite.nonce));
                self.page = Page::Devices;
            }
            row_start(ui, |ui| {
                ui.monospace(&invite.device.id.to_string()[..12])
                    .on_hover_text(invite.device.id.to_string());
                identity(ui, &invite.device);
            });
        });
        menu_row(ui, |ui| {
            row_start(ui, |ui| {
                warning(
                    ui,
                    if invite.recipients.is_empty() {
                        "Allow this device to synchronize"
                    } else {
                        "Share settings with these devices"
                    },
                    "All of the following devices will receive your profile signing keys and network join credentials.",
                );
            })
        });
        for d in &invite.recipients {
            menu_row(ui, |ui| {
                row_start(ui, |ui| {
                    ui.weak(icon::DEVICES);
                    identity(ui, d);
                })
            });
        }
    }
}
