//! Pair a device using a one-time code or its equivalent QR symbol.
mod roster;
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

/// Transient editing state, separate from the agent's authoritative invitation.
#[derive(Clone, Default)]
pub struct Form {
    entering: bool,
    draft: String,
    error: Option<String>,
    requested: Option<Input>,
    waiting: Option<std::time::Instant>,
}
impl Form {
    /// Handle a scanned or pasted value. Joining always requires a user gesture.
    pub fn receive(&mut self, text: &str) {
        self.entering = true;
        match PairingCode::parse(text) {
            Ok(code) => {
                self.draft = code.expose().to_owned();
                self.error = None;
            }
            Err(e) => self.error = Some(e.to_string()),
        }
    }
    /// Consume the next platform input request.
    pub fn take_input(&mut self) -> Option<Input> {
        self.requested.take()
    }
    /// Render code generation, entry and group consent.
    pub fn show(&mut self, ui: &mut Ui, group: &DeviceGroup, mobile: bool) -> Option<GroupAction> {
        let mut action = None;
        if let Some((code, expires)) = &group.code {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let left = expires.saturating_sub(now);
            ui.horizontal(|ui| {
                ui.strong("Pairing code");
                ui.small(format!("{}:{:02}", left / 60, left % 60));
                if ui
                    .small_button(icon::X)
                    .on_hover_text("Cancel code")
                    .clicked()
                {
                    action = Some(GroupAction::CancelCode);
                }
            });
            ui.monospace(code.expose());
            ui.small("Use on your other device to share profiles and network keys.");
            ui.horizontal(|ui| {
                if ui.small_button(format!("{} Copy", icon::COPY)).clicked() {
                    ui.ctx().copy_text(code.expose().into());
                }
                if ui
                    .small_button(format!("{} Show QR", icon::QR_CODE))
                    .clicked()
                {
                    ui.ctx()
                        .data_mut(|d| d.insert_temp(egui::Id::new("pair-qr-open"), true));
                }
            });
        } else if self.entering {
            let field = ui.add(
                egui::TextEdit::singleline(&mut self.draft)
                    .hint_text("Pairing code")
                    .desired_width(f32::INFINITY)
                    .char_limit(64),
            );
            ui.horizontal(|ui| {
                if ui.small_button("Paste").clicked() {
                    if mobile {
                        self.requested = Some(Input::Paste);
                    } else {
                        field.request_focus();
                        ui.ctx()
                            .send_viewport_cmd(egui::ViewportCommand::RequestPaste);
                    }
                }
                if mobile && ui.small_button("Scan QR").clicked() {
                    self.requested = Some(Input::Scan);
                }
                if ui
                    .add_enabled(
                        !self.draft.trim().is_empty(),
                        egui::Button::new("Continue").small(),
                    )
                    .clicked()
                {
                    match PairingCode::parse(&self.draft) {
                        Ok(code) => {
                            action = Some(GroupAction::UseCode(code));
                            self.draft.zeroize();
                            self.error = None;
                            self.entering = false;
                            self.waiting = Some(std::time::Instant::now());
                        }
                        Err(e) => self.error = Some(e.to_string()),
                    }
                }
                if ui.small_button(icon::X).on_hover_text("Cancel").clicked() {
                    self.entering = false;
                    self.error = None;
                    self.draft.zeroize();
                }
            });
            if let Some(error) = &self.error {
                ui.colored_label(ui.visuals().error_fg_color, error);
            }
        } else {
            ui.horizontal(|ui| {
                if ui
                    .small_button("Create code")
                    .on_hover_text("Invite another device on this network for five minutes")
                    .clicked()
                {
                    action = Some(GroupAction::CreateCode);
                }
                if group.members.is_empty() && ui.small_button("Enter code").clicked() {
                    self.entering = true;
                    self.waiting = None;
                }
            });
        }
        if !group.invites.is_empty() || !group.members.is_empty() {
            self.waiting = None;
        }
        if self
            .waiting
            .is_some_and(|at| at.elapsed() < std::time::Duration::from_secs(8))
        {
            ui.weak("Waiting for invitation…");
        }
        for invite in &group.invites {
            let peer = &invite.device;
            let name = if peer.name.is_empty() {
                peer.id.to_string()[..10].to_owned()
            } else {
                peer.name.clone()
            };
            if invite.incoming {
                ui.strong(format!("Join {name}’s group?"))
                    .on_hover_text(peer.id.to_string());
                ui.small("All paired devices share profile keys and network credentials.");
                ui.collapsing(
                    format!("Devices with access ({})", invite.recipients.len()),
                    |ui| {
                        for d in &invite.recipients {
                            let label = if d.name.is_empty() {
                                d.id.to_string()[..10].to_owned()
                            } else {
                                d.name.clone()
                            };
                            ui.label(label).on_hover_text(d.id.to_string());
                        }
                    },
                );
            } else {
                ui.small(format!("Waiting for {name}"))
                    .on_hover_text(peer.id.to_string());
            }
            ui.horizontal(|ui| {
                if invite.incoming && ui.small_button("Join group").clicked() {
                    action = Some(GroupAction::Accept(peer.id, invite.nonce));
                }
                if ui
                    .small_button(if invite.incoming {
                        "Decline"
                    } else {
                        "Cancel invitation"
                    })
                    .clicked()
                {
                    action = Some(GroupAction::Dismiss(peer.id, invite.nonce));
                }
            });
        }
        action
    }
}

/// Display a large QR in its own desktop viewport or in the phone viewport.
pub fn qr_window(ctx: &Context, group: Option<&DeviceGroup>, mobile: bool) {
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
        ui.monospace(code.expose());
    };
    let mut open = true;
    if mobile {
        egui::Window::new("Pair device")
            .open(&mut open)
            .resizable(false)
            .show(ctx, paint);
    } else {
        ctx.show_viewport_immediate(
            egui::ViewportId::from_hash_of("pair-qr"),
            egui::ViewportBuilder::default()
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
    }
    if !open {
        ctx.data_mut(|d| d.remove::<bool>(id));
    }
}
