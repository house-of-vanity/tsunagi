#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;
use egui::{Context, Event, FullOutput, Pos2, Rect};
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
fn profile_popup_keeps_pairing_and_deletion_actions_reachable() {
    use crate::agent::Snapshot;
    use tsunagi::identity::{ProfileAction, ProfileInfo, Profiles};
    let active = tsunagi::DeviceIdentity::generate().endpoint_id();
    let second = tsunagi::DeviceIdentity::generate().endpoint_id();
    let snapshot = Snapshot {
        profiles: Some(Ok(Profiles {
            active,
            entries: vec![
                ProfileInfo {
                    id: active,
                    name: "Default".into(),
                },
                ProfileInfo {
                    id: second,
                    name: "Studio".into(),
                },
            ],
        }
        .into())),
        group: Some(Ok(DeviceGroup {
            candidates: vec![peer()],
            ..Default::default()
        }
        .into())),
        ..Default::default()
    };
    let ctx = Context::default();
    let draw = |events: Vec<Event>| {
        let mut action = None;
        let out = ctx.run(
            egui::RawInput {
                events,
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(288., 500.))),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.label("device id");
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            action = crate::profiles::selector(ui, &snapshot, |_| {
                                panic!("unexpected group action")
                            });
                        });
                    });
                });
            },
        );
        (out, action)
    };
    let click = |at| {
        let button = |pressed| Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        draw(vec![Event::PointerMoved(at), button(true)]);
        draw(vec![button(false)]).1
    };
    let at = |s: &str| {
        // The popup sizes itself on its first frame.
        draw(vec![]);
        let (out, _) = draw(vec![]);
        label(&out, s)
            .unwrap_or_else(|| panic!("missing menu control {s}"))
            .center()
    };
    assert!(
        click(at(&format!(
            "{} Default {}",
            icon::USER_CIRCLE,
            icon::CARET_DOWN
        )))
        .is_none()
    );
    let baseline = at("This device").y;
    assert!(click(at("Enter code")).is_none());
    at(icon::CLIPBOARD);
    assert!(click(at(icon::ARROW_LEFT)).is_none());
    assert!((at("This device").y - baseline).abs() < 1.);
    assert!(click(at(icon::TRASH)).is_none());
    assert!((at("This device").y - baseline).abs() < 1.);
    assert!(click(at(icon::X)).is_none());
    assert!(click(at(icon::TRASH)).is_none());
    assert!(matches!(click(at("Delete for all")),Some(ProfileAction::Delete(id)) if id==active));
}
