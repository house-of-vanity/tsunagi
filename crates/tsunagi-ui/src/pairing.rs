//! Shared Tsunagi pairing for device management and plugins.
//!
//! When both devices already see each other, enter the 24-character code and
//! accept the offer on the joining device. For first contact, scan or copy the
//! full invitation and approve the request on the issuing device. Both paths
//! use the agent's device group and its single-use, five-minute credentials.
mod roster;
use crate::widgets::{hint, menu_icon, menu_row, row_start};
use egui::{Color32, Context, Ui};
use egui_phosphor::regular as icon;
use qrcodegen::{QrCode, QrCodeEcc};
pub use roster::GroupMenu;
use tsunagi::identity::{DeviceGroup, GroupAction, PairingCode};
use zeroize::Zeroize;

/// Input that needs the Android clipboard or camera.
#[derive(Clone, Copy)]
pub enum Input {
    /// Read the clipboard after a tap.
    Paste,
    /// Scan one QR symbol.
    Scan,
}

/// Transient state for manual entry, the clipboard and Android camera.
#[derive(Clone, Default)]
pub struct Form {
    plugins: tsunagi::identity::Plugins,
    draft: zeroize::Zeroizing<String>,
    invitation: Option<PairingCode>,
    error: Option<String>,
    requested: Option<Input>,
    focus: bool,
}
impl Form {
    // Six groups of four characters and five optional separators.
    const SHORT_LEN: usize = 6 * 4 + 5;

    /// Load a scanned or pasted code into the field for review.
    pub fn receive(&mut self, text: &str) {
        self.draft.zeroize();
        self.invitation = None;
        match PairingCode::parse(text) {
            Ok(code) => {
                if code.is_invitation() {
                    self.invitation = Some(code);
                } else {
                    self.draft.push_str(code.expose());
                }
                self.error = None;
            }
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    /// Consume the next platform input request.
    pub fn take_input(&mut self) -> Option<Input> {
        self.requested.take()
    }

    fn entry(&mut self, ui: &mut Ui) -> Option<GroupAction> {
        let mobile = ui.ctx().os() == egui::os::OperatingSystem::Android;
        // Consume full clipboard input before TextEdit can paint a ticket or
        // include it in its undo history. Android camera input uses receive too.
        let id = ui.make_persistent_id("pairing-code");
        if ui.memory(|m| m.has_focus(id)) {
            ui.input_mut(|input| {
                input.events.retain_mut(|event| {
                    let text = match event {
                        egui::Event::Paste(text) => text,
                        egui::Event::Text(text)
                        | egui::Event::Ime(egui::ImeEvent::Commit(text))
                            if text.len() > Self::SHORT_LEN =>
                        {
                            text
                        }
                        _ => return true,
                    };
                    self.receive(text);
                    text.zeroize();
                    false
                });
            });
        }
        let mut submit = false;
        menu_row(ui, |ui| {
            let enabled = self.invitation.is_some() || !self.draft.trim().is_empty();
            submit = ui
                .add_enabled_ui(enabled, |ui| {
                    menu_icon(ui, icon::ARROW_RIGHT, "Continue with this code")
                })
                .inner
                .clicked();
            if mobile && menu_icon(ui, icon::SCAN, "Scan QR with camera").clicked() {
                self.requested = Some(Input::Scan);
            }
            let paste = menu_icon(ui, icon::CLIPBOARD, "Paste pairing code").clicked();
            row_start(ui, |ui| {
                let field = ui.add(
                    egui::TextEdit::singleline(&mut *self.draft)
                        .id(id)
                        .hint_text(if self.invitation.is_some() {
                            "Invitation ready"
                        } else {
                            "Pairing code"
                        })
                        .font(egui::TextStyle::Monospace)
                        .desired_width(ui.available_width())
                        .char_limit(Self::SHORT_LEN),
                );
                if field.changed() {
                    self.invitation = None;
                    self.error = None;
                }
                if std::mem::take(&mut self.focus) || paste {
                    field.request_focus();
                }
                if paste {
                    if mobile {
                        self.requested = Some(Input::Paste);
                    } else {
                        ui.ctx()
                            .send_viewport_cmd(egui::ViewportCommand::RequestPaste);
                    }
                }
                submit |=
                    enabled && field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            });
        });
        if submit {
            if let Some(code) = self.invitation.take() {
                return Some(GroupAction::JoinInvitation(code, self.plugins));
            }
            match PairingCode::parse(&self.draft) {
                Ok(code) => {
                    self.draft.zeroize();
                    return Some(GroupAction::UseCode(code));
                }
                Err(e) => self.error = Some(e.to_string()),
            }
        }
        None
    }
}

/// Edit one local subscription at a time; the next agent snapshot acknowledges the change.
pub fn plugin_menu(ui: &mut Ui, group: Option<&DeviceGroup>, busy: bool) -> Option<GroupAction> {
    plugin_menu_for(ui, group, busy, Default::default(), |_| {})
}

/// A missing APK is informational. Keep the hit target active for touch hints.
pub fn missing(ui: &mut Ui, name: &str, reason: &str) {
    let label = egui::Label::new(egui::RichText::new(name).weak()).sense(egui::Sense::click());
    hint(ui.add(label), reason);
}

/// Only installed implementations can change the local subscription.
pub fn plugin_menu_for(
    ui: &mut Ui,
    group: Option<&DeviceGroup>,
    busy: bool,
    installed: tsunagi::identity::Plugins,
    extra: impl FnOnce(&mut Ui),
) -> Option<GroupAction> {
    let mut action = None;
    ui.menu_button("Plugins", |ui| {
        ui.set_min_width(170.);
        let plugins = group.map(|g| g.plugins).unwrap_or_default();
        ui.add_enabled_ui(group.is_some() && !busy, |ui| {
            for &(plugin, manifest) in crate::INSTALLED {
                let mut enabled = plugins.enabled(plugin);
                let name = manifest.name;
                if !installed.enabled(plugin) {
                    missing(ui, name, &format!("Requires the {name} plugin"));
                } else if ui.checkbox(&mut enabled, name).changed() {
                    action = Some(GroupAction::SetPlugin(plugin, enabled));
                }
            }
            extra(ui);
        });
    });
    action
}

fn issued(ui: &mut Ui, code: &PairingCode) {
    menu_row(ui, |ui| {
        let copy = if code.is_invitation() {
            "Copy invitation"
        } else {
            "Copy pairing code"
        };
        if menu_icon(ui, icon::COPY, copy).clicked() {
            ui.ctx().copy_text(code.expose().into());
        }
        row_start(ui, |ui| {
            if code.is_invitation() {
                ui.add(egui::Label::new("Scan QR or copy invitation").truncate());
                return;
            }
            let label = ui.add(
                egui::Label::new(egui::RichText::new(code.expose()).monospace().strong())
                    .truncate(),
            );
            hint(label, "Enter this code on your other device to pair it.");
        });
    });
}

fn open_qr(ctx: &Context) {
    ctx.data_mut(|d| d.insert_temp(egui::Id::new("pair-qr-open"), true));
}

/// Display a large QR in its own desktop viewport or in the phone viewport.
pub fn qr_window(
    ctx: &Context,
    group: Option<&DeviceGroup>,
    desktop: Option<egui::ViewportBuilder>,
) {
    let id = egui::Id::new("pair-qr-open");
    let cache = id.with("symbol");
    let Some((code, _)) = group
        .and_then(|g| g.code.as_ref())
        .filter(|_| ctx.data_mut(|d| d.get_temp::<bool>(id)).unwrap_or(false))
    else {
        ctx.data_mut(|d| {
            d.remove::<bool>(id);
            d.remove::<(PairingCode, std::sync::Arc<QrCode>)>(cache);
        });
        return;
    };
    let cached = ctx.data_mut(|d| d.get_temp::<(PairingCode, std::sync::Arc<QrCode>)>(cache));
    let qr = match cached {
        Some((old, qr)) if &old == code => qr,
        _ => {
            let Ok(symbol) = QrCode::encode_text(code.expose(), QrCodeEcc::Medium) else {
                return;
            };
            let qr = std::sync::Arc::new(symbol);
            ctx.data_mut(|d| d.insert_temp(cache, (code.clone(), qr.clone())));
            qr
        }
    };
    let paint = |ui: &mut Ui| {
        let side = qr.size() + 8;
        let scale = ui.ctx().pixels_per_point();
        let cell = (ui.available_width().min(440.) * scale / side as f32)
            .floor()
            .max(1.)
            / scale;
        let (r, _) =
            ui.allocate_exact_size(egui::Vec2::splat(cell * side as f32), egui::Sense::hover());
        ui.painter().rect_filled(r, 0., Color32::WHITE);
        for y in 0..qr.size() {
            for x in 0..qr.size() {
                if qr.get_module(x, y) {
                    let p = r.min + egui::vec2((x + 4) as f32 * cell, (y + 4) as f32 * cell);
                    ui.painter().rect_filled(
                        egui::Rect::from_min_size(p, egui::Vec2::splat(cell)),
                        0.,
                        Color32::BLACK,
                    );
                }
            }
        }
        if !code.is_invitation() {
            ui.monospace(code.expose());
        }
    };
    let mut open = true;
    if let Some(viewport) = desktop {
        ctx.show_viewport_immediate(
            egui::ViewportId::from_hash_of("pair-qr"),
            viewport
                .with_title("Tsunagi pairing code")
                .with_inner_size([372., 402.])
                .with_min_inner_size([280., 310.]),
            |child, _| {
                if child.input(|i| i.viewport().close_requested()) {
                    open = false;
                }
                egui::CentralPanel::default().show(child, |ui| ui.vertical_centered(paint));
            },
        );
    } else {
        egui::Window::new("Pair device")
            .open(&mut open)
            .resizable(false)
            .show(ctx, paint);
    }
    if !open {
        ctx.data_mut(|d| d.remove::<bool>(id));
    }
}

/// Show a pending admission above the current screen until the issuer decides.
pub fn approval_banner(
    ctx: &Context,
    group: Option<&DeviceGroup>,
    busy: bool,
) -> Option<GroupAction> {
    let inset = egui::Id::new("notice top inset");
    let Some(invite) = group.and_then(|g| g.invites.iter().find(|i| i.incoming)) else {
        ctx.data_mut(|d| d.remove::<f32>(inset));
        return None;
    };
    let mut action = None;
    let key = invite.device.id.to_string();
    let result = egui::TopBottomPanel::top("device admission").show(ctx, |ui| {
        ui.horizontal(|ui| {
            ui.label(icon::DEVICES);
            ui.add(egui::Label::new(egui::RichText::new("Pair device?").strong()).truncate());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add_enabled(!busy, egui::Button::new("Accept")).clicked() {
                    action = Some(GroupAction::Accept(invite.device.id, invite.nonce));
                }
                if ui
                    .add_enabled(!busy, egui::Button::new("Decline"))
                    .clicked()
                {
                    action = Some(GroupAction::Dismiss(invite.device.id, invite.nonce));
                }
            });
        });
        let name = if invite.device.name.is_empty() {
            "Device"
        } else {
            &invite.device.name
        };
        ui.add(
            egui::Label::new(egui::RichText::new(format!("{name} · {}", &key[..10])).small())
                .truncate(),
        )
        .on_hover_text(key);
    });
    ctx.data_mut(|d| d.insert_temp(inset, result.response.rect.bottom() + 4.));
    action
}
