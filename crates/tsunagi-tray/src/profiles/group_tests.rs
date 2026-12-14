#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use eframe::egui;
use egui::{Context, Event, FullOutput, Pos2, Rect};
use egui_phosphor::regular as icon;
use std::str::FromStr;
use tsunagi::identity::{DeviceGroup, GroupAction, GroupDevice};
use tsunagi::iroh_types::EndpointId;
use tsunagi_ui::pairing::GroupMenu;

fn peer() -> GroupDevice {
    GroupDevice {
        id: EndpointId::from_str(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        )
        .unwrap(),
        name: "Laptop".to_owned(),
        online: true,
    }
}

fn label(out: &FullOutput, target: &str) -> Option<Rect> {
    out.shapes.iter().find_map(|s| match &s.shape {
        egui::Shape::Text(t) if t.galley.text() == target => Some(t.visual_bounding_rect()),
        _ => None,
    })
}

#[test]
fn narrow_menu_displays_the_entire_code_and_both_export_actions_in_place() {
    let ctx = Context::default();
    ctx.set_fonts(tsunagi_ui::app_fonts());
    let value = "C0DE-1234-ABCD-EFGH-IJKL-MNOP";
    let code = tsunagi::identity::PairingCode::parse(value).unwrap();
    let expiry = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 300;
    let group = DeviceGroup {
        members: vec![peer()],
        code: Some((code, expiry)),
        ..Default::default()
    };
    let mut menu = GroupMenu::default();
    let last = std::cell::RefCell::new(None);
    let mut draw = |events: Vec<Event>| {
        ctx.run(
            egui::RawInput {
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.set_width(248.);
                    ui.spacing_mut().interact_size.y = 21.;
                    ui.spacing_mut().item_spacing = egui::vec2(4., 2.);
                    last.replace(menu.contents(ui, &group));
                    ui.label("after menu");
                });
            },
        )
    };
    let idle = draw(vec![]);
    let pos = label(&idle, "Invite").unwrap().center();
    for pressed in [true, false] {
        draw(vec![
            Event::PointerMoved(pos),
            Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: Default::default(),
            },
        ]);
    }
    let shown = draw(vec![]);
    let code = shown
        .shapes
        .iter()
        .find_map(|s| match &s.shape {
            egui::Shape::Text(t) if t.galley.text() == value => Some(t),
            _ => None,
        })
        .unwrap();
    assert!(!code.galley.elided);
    assert!(code.visual_bounding_rect().right() < label(&shown, icon::COPY).unwrap().left());
    assert!(label(&shown, icon::QR_CODE).is_some());
    assert_eq!(label(&idle, "after menu"), label(&shown, "after menu"));
    let invalidate = shown
        .shapes
        .iter()
        .find_map(|s| match &s.shape {
            egui::Shape::Text(t) if t.galley.text().contains(icon::ARROW_CLOCKWISE) => {
                Some(t.visual_bounding_rect().center())
            }
            _ => None,
        })
        .unwrap();
    assert!(label(&shown, icon::X).is_none());
    for pressed in [true, false] {
        draw(vec![
            Event::PointerMoved(invalidate),
            Event::PointerButton {
                pos: invalidate,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: Default::default(),
            },
        ]);
    }
    assert_eq!(last.take(), Some(GroupAction::CancelCode));
}

#[test]
fn unlink_requires_confirmation_for_the_selected_device() {
    let ctx = Context::default();
    let device = peer();
    let group = DeviceGroup {
        members: vec![device.clone()],
        networks: vec![(tsunagi::NetworkId::from_bytes([7; 32]), "Home".into())],
        ..Default::default()
    };
    let mut state = GroupMenu::default();
    let mut draw = |events: Vec<Event>| {
        let mut action = None;
        let out = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(260., 350.))),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    action = state.contents(ui, &group);
                    ui.label("after menu");
                });
            },
        );
        (out, action)
    };
    let button = |pos, pressed| Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: Default::default(),
    };
    let (out, _) = draw(vec![]);
    let bottom = label(&out, "after menu").unwrap().top();
    let at = label(&out, icon::LINK_BREAK).unwrap().center();
    draw(vec![Event::PointerMoved(at), button(at, true)]);
    assert!(draw(vec![button(at, false)]).1.is_none());
    let (confirm, _) = draw(vec![]);
    assert!((label(&confirm, "after menu").unwrap().top() - bottom).abs() < 1.);
    assert!(label(&confirm, "Invite").is_none());
    let rotate = label(&confirm, "Revoke access…").unwrap().center();
    draw(vec![Event::PointerMoved(rotate), button(rotate, true)]);
    draw(vec![button(rotate, false)]);
    let (keys, _) = draw(vec![]);
    assert!((label(&keys, "after menu").unwrap().top() - bottom).abs() < 1.);
    assert!(label(&keys, "Home").is_some());
    let back = label(&keys, icon::ARROW_LEFT).unwrap().center();
    draw(vec![Event::PointerMoved(back), button(back, true)]);
    draw(vec![button(back, false)]);
    let (confirm, _) = draw(vec![]);
    let at = label(&confirm, "Unlink").unwrap().center();
    draw(vec![Event::PointerMoved(at), button(at, true)]);
    assert_eq!(
        draw(vec![button(at, false)]).1,
        Some(GroupAction::Unlink(device.id))
    );
}

#[test]
fn devices_menu_opens_without_a_profile_and_keeps_pairing_reachable() {
    let ctx = Context::default();
    let snapshot = crate::agent::Snapshot {
        group: Some(Ok(DeviceGroup::default().into())),
        ..Default::default()
    };
    let frame = |events| {
        ctx.run(
            egui::RawInput {
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    super::devices(ui, &snapshot, |_| {});
                });
            },
        )
    };
    let pos = label(&frame(vec![]), "My devices").unwrap().center();
    for pressed in [true, false] {
        frame(vec![
            Event::PointerMoved(pos),
            Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: Default::default(),
            },
        ]);
    }
    frame(vec![]);
    let open = frame(vec![]);
    assert!(label(&open, "Enter code").is_some());
    assert!(label(&open, "Profiles").is_none());
}

#[test]
fn shared_issuer_banner_targets_the_displayed_request_on_phone_and_desktop() {
    for width in [320., 460.] {
        for decision in ["Accept", "Decline"] {
            let ctx = Context::default();
            let device = peer();
            let group = DeviceGroup {
                invites: vec![tsunagi::identity::GroupInvite {
                    nonce: [7; 16],
                    device: device.clone(),
                    incoming: true,
                    recipients: vec![],
                }],
                ..Default::default()
            };
            let mut action = None;
            let mut frame = |events| {
                ctx.run(
                    egui::RawInput {
                        events,
                        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(width, 420.))),
                        ..Default::default()
                    },
                    |ctx| {
                        if let Some(selected) =
                            tsunagi_ui::pairing::approval_banner(ctx, Some(&group), false)
                        {
                            action = Some(selected);
                        }
                    },
                )
            };
            let screen = frame(vec![]);
            assert!(label(&screen, "Pair device?").is_some());
            let pos = label(&screen, decision).unwrap().center();
            for pressed in [true, false] {
                frame(vec![
                    Event::PointerMoved(pos),
                    Event::PointerButton {
                        pos,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: Default::default(),
                    },
                ]);
            }
            assert_eq!(
                action,
                Some(if decision == "Accept" {
                    GroupAction::Accept(device.id, [7; 16])
                } else {
                    GroupAction::Dismiss(device.id, [7; 16])
                })
            );
        }
    }
}
