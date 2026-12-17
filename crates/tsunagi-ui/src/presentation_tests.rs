#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::{
    client::{Client, Command},
    devices, home,
    stats::{Traffic, Unit},
};
use egui::{Context, Event, FullOutput, Pos2, Rect, Vec2};
use egui_phosphor::regular as icon;
use tsunagi::ipc::{
    DataPathReport, MemberReport, NetworkReport, OverlayPeerReport, OverlayReport, PeerReport,
};

#[test]
fn multilingual_text_symbols_and_emoji_have_glyphs_in_labels_code_and_titles() {
    let ctx = Context::default();
    ctx.set_fonts(crate::app_fonts());
    let _ = ctx.run(Default::default(), |ctx| {
        for family in [
            egui::FontFamily::Proportional,
            egui::FontFamily::Monospace,
            egui::FontFamily::Name("Bold".into()),
        ] {
            let font = egui::FontId::new(16., family);
            // Use bundled faces only: a developer's installed fonts must not hide
            // missing glyphs on a clean desktop or Android device.
            for c in concat!(
                "English Français Español Português Deutsch Polski Čeština Türkçe Tiếng Việt ",
                "Ελληνικά Русский Українська Български Қазақша ",
                "日本語 ひらがな カタカナ 漢字 简体中文 繁體中文 한국어 ",
                "Հայերեն ქართული → ← ↑ ↓ ↔ ✓ λ 🐶 💡 🧭 🥳 🚀"
            )
            .chars()
            {
                assert!(
                    ctx.fonts(|f| f.has_glyph(&font, c)),
                    "missing {c} in {font:?}"
                );
            }
        }
    });
}

#[test]
fn keyboard_focus_explains_an_icon_and_the_shared_font_contains_the_status_glyphs() {
    let ctx = Context::default();
    ctx.set_fonts(crate::app_fonts());
    let draw = |time| {
        frame(&ctx, egui::vec2(360., 500.), time, vec![], |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let r = crate::widgets::icon_button(ui, icon::EYE, "Show secret");
                r.request_focus();
                let font = egui::TextStyle::Body.resolve(ui.style());
                for glyph in [
                    icon::EYE,
                    icon::EYE_SLASH,
                    icon::NETWORK,
                    icon::CHECK_CIRCLE,
                    icon::WARNING,
                    icon::MINUS_CIRCLE,
                    icon::PAUSE_CIRCLE,
                    icon::MOON,
                    icon::SIGN_OUT,
                    icon::FINGERPRINT,
                    icon::HASH,
                    icon::TREE_STRUCTURE,
                    icon::DEVICE_MOBILE,
                    icon::DEVICES,
                    icon::BROADCAST,
                    icon::FLOW_ARROW,
                    icon::GITHUB_LOGO,
                    icon::SCALES,
                ] {
                    assert!(
                        ui.fonts(|f| f.has_glyphs(&font, glyph)),
                        "missing glyph {glyph}"
                    );
                }
            });
        })
    };
    draw(0.);
    draw(0.1);
    assert!(label(&draw(0.2), "Show secret").is_some());
}

#[test]
fn long_protocol_hints_wrap_inside_narrow_windows_on_hover_and_focus() {
    const DETAIL: &str =
        "Pairwise Amnezia-masked UDP with fresh private profiles on every connection attempt";
    for (width, enabled, focus) in [
        (360., true, false),
        (320., false, false),
        (240., true, true),
    ] {
        let ctx = Context::default();
        ctx.set_os(egui::os::OperatingSystem::Mac);
        ctx.set_fonts(crate::app_fonts());
        ctx.style_mut(|s| s.interaction.tooltip_delay = 0.);
        let size = egui::vec2(width, 400.);
        let draw = |time, events| {
            frame(&ctx, size, time, events, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::TOP), |ui| {
                        let button = ui.add_enabled(enabled, egui::Button::new(icon::INFO));
                        if focus {
                            button.request_focus();
                        }
                        crate::widgets::hint(button, DETAIL);
                    });
                });
            })
        };
        let first = draw(0., vec![]);
        let pos = label(&first, icon::INFO).unwrap().center();
        draw(0.1, vec![Event::PointerMoved(pos)]);
        draw(0.8, vec![]);
        let out = draw(1., vec![]);
        let (text, clip) = out
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == DETAIL => Some((t, s.clip_rect)),
                _ => None,
            })
            .expect("the full tooltip should be shown");
        let ink = text.visual_bounding_rect();
        assert!(
            text.galley.rows.len() > 1,
            "the tooltip stayed on one line at width {width}"
        );
        assert!(
            Rect::from_min_size(Pos2::ZERO, size).contains_rect(ink) && clip.contains_rect(ink),
            "window {width}, clip {clip:?}, text {ink:?}"
        );
    }
}

struct ReadOnly;
impl Client for ReadOnly {
    fn busy(&self) -> bool {
        false
    }
    fn send(&self, _: Command) {
        panic!("reading the UI issued a command");
    }
}
fn frame(
    ctx: &Context,
    size: Vec2,
    time: f64,
    events: Vec<Event>,
    draw: impl FnMut(&Context),
) -> FullOutput {
    ctx.run(
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
            time: Some(time),
            events,
            ..Default::default()
        },
        draw,
    )
}
fn label(frame: &FullOutput, value: &str) -> Option<Rect> {
    frame.shapes.iter().find_map(|s| match &s.shape {
        egui::Shape::Text(t) if t.galley.text() == value => Some(t.visual_bounding_rect()),
        _ => None,
    })
}
fn press(pos: Pos2, pressed: bool) -> Event {
    Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: Default::default(),
    }
}

mod pairing {
    use super::*;
    use crate::pairing::{GroupMenu, qr_window};
    use tsunagi::identity::{DeviceGroup, GroupAction, GroupDevice, PairingCode};

    const SHORT: &str = "C0DE-1234-ABCD-EFGH-IJKL-MNOP";

    #[derive(Default)]
    struct Menu {
        ctx: Context,
        group: DeviceGroup,
        view: GroupMenu,
        action: Option<GroupAction>,
    }

    impl Menu {
        fn draw(&mut self, events: Vec<Event>) -> FullOutput {
            self.ctx.run(
                egui::RawInput {
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        ui.set_width(248.);
                        self.action = self.view.contents(ui, &self.group);
                    });
                    qr_window(ctx, Some(&self.group), None);
                },
            )
        }

        fn click(&mut self, text: &str) -> FullOutput {
            let pos = label(&self.draw(vec![]), text).expect(text).center();
            self.draw(vec![Event::PointerMoved(pos), press(pos, true)]);
            self.draw(vec![Event::PointerMoved(pos), press(pos, false)])
        }
    }

    fn no_ticket(frame: &FullOutput) {
        assert!(frame.shapes.iter().all(|s| !matches!(
            &s.shape, egui::Shape::Text(t) if t.galley.text().contains("tsng1-")
        )));
    }

    #[test]
    fn short_code_needs_a_peer_and_uses_the_existing_pairing_actions() {
        let mut menu = Menu::default();
        menu.click("Invite");
        assert_eq!(menu.action, None);
        menu.click("Short code");
        assert_eq!(menu.action, None);
        menu.group
            .networks
            .push((tsunagi::NetworkId::from_bytes([1; 32]), "Home".into()));
        menu.click("Short code");
        assert_eq!(menu.action, None);
        menu.group.candidates.push(GroupDevice {
            id: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
                .parse()
                .unwrap(),
            name: "Phone".into(),
            online: false,
        });
        menu.click("Short code");
        assert_eq!(menu.action, None);
        menu.group.candidates[0].online = true;
        menu.click("Short code");
        assert_eq!(menu.action, Some(GroupAction::CreateCode));
        menu.group.code = Some((PairingCode::parse(SHORT).unwrap(), u64::MAX));
        assert!(label(&menu.draw(vec![]), SHORT).is_some());

        let mut phone = Menu::default();
        phone.view.enter_code(SHORT);
        phone.click(icon::ARROW_RIGHT);
        assert_eq!(
            phone.action,
            Some(GroupAction::UseCode(PairingCode::parse(SHORT).unwrap()))
        );
    }

    #[test]
    fn invalid_paste_clears_the_previous_invitation_without_revealing_it() {
        let mut phone = Menu::default();
        phone.click("Enter code");
        phone.draw(vec![]);
        phone.draw(vec![Event::Paste("tsng1-QUJD".into())]);
        let rejected = phone.draw(vec![Event::Paste("tsng1-!?".into())]);
        no_ticket(&rejected);
        assert!(label(&phone.draw(vec![]), "Invalid code").is_some());
        phone.click(icon::ARROW_RIGHT);
        assert_eq!(phone.action, None);
    }

    #[test]
    fn first_contact_ticket_only_leaves_the_menu_via_qr_or_explicit_copy() {
        let mut menu = Menu::default();
        menu.click("Invite");
        menu.click("QR or copy");
        assert_eq!(menu.action, Some(GroupAction::CreateInvitation));
        let text = format!("tsng1-{}", "QUJD".repeat(80));
        let ticket = PairingCode::parse(&text).unwrap();
        menu.group.code = Some((ticket.clone(), u64::MAX));
        no_ticket(&menu.draw(vec![]));
        let shown = menu.draw(vec![]);
        no_ticket(&shown);
        assert!(label(&shown, "Pair device").is_some());
        let copied = menu.click(icon::COPY);
        assert!(
            copied.platform_output.commands.iter().any(|cmd| {
                matches!(cmd, egui::OutputCommand::CopyText(value) if value == &text)
            })
        );

        for pasted in [false, true] {
            let mut phone = Menu::default();
            if pasted {
                phone.click("Enter code");
                phone.draw(vec![]);
                no_ticket(&phone.draw(vec![Event::Paste(text.clone())]));
            } else {
                phone.view.enter_code(&text);
            }
            let review = phone.draw(vec![]);
            no_ticket(&review);
            assert!(label(&review, "Invitation ready").is_some());
            phone.click(icon::ARROW_RIGHT);
            assert!(
                matches!(phone.action, Some(GroupAction::JoinInvitation(code, _)) if code == ticket)
            );
        }
    }
}

#[test]
fn secret_eye_masks_by_default_and_long_touch_explains_without_revealing() {
    let ctx = Context::default();
    ctx.set_fonts(crate::app_fonts());
    ctx.set_os(egui::os::OperatingSystem::Android);
    let mut form = home::JoinForm::default();
    form.secret.push_str("test-only-value");
    let mut draw = |time, events| {
        frame(&ctx, egui::vec2(360., 720.), time, events, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| home::draw_join(ui, &ReadOnly, &mut form));
        })
    };
    draw(0., vec![]);
    let masked = draw(0.1, vec![]);
    assert!(label(&masked, "test-only-value").is_none());
    let eye = label(&masked, icon::EYE)
        .expect("show secret button")
        .center();
    let touch = |phase| Event::Touch {
        device_id: egui::TouchDeviceId(0),
        id: egui::TouchId(1),
        phase,
        pos: eye,
        force: None,
    };
    draw(
        0.2,
        vec![
            touch(egui::TouchPhase::Start),
            Event::PointerMoved(eye),
            press(eye, true),
        ],
    );
    draw(1.2, vec![]);
    let held = draw(1.3, vec![]);
    assert!(label(&held, "Show secret").is_some());
    draw(
        1.4,
        vec![
            touch(egui::TouchPhase::End),
            press(eye, false),
            Event::PointerGone,
        ],
    );
    assert!(label(&draw(1.5, vec![]), "test-only-value").is_none());
    for (time, visible) in [(2., true), (3., false)] {
        draw(time, vec![Event::PointerMoved(eye), press(eye, true)]);
        draw(time + 0.1, vec![press(eye, false)]);
        let out = draw(time + 0.2, vec![]);
        assert_eq!(label(&out, "test-only-value").is_some(), visible);
        assert!(label(&out, if visible { icon::EYE_SLASH } else { icon::EYE }).is_some());
    }
}

#[test]
fn rotating_the_devices_view_keeps_the_peer_and_fits_traffic_and_states_on_screen() {
    let ctx = Context::default();
    ctx.set_os(egui::os::OperatingSystem::Android);
    ctx.set_fonts(crate::app_fonts());
    let mut net = NetworkReport {
        name: "lab".into(),
        network_id: "network".into(),
        ..Default::default()
    };
    for (id, state) in [
        ("alpha", "ready"),
        ("bravo", "waiting"),
        ("charlie", "error"),
        ("delta", "offline"),
        ("echo", "control only"),
        ("foxtrot", "idle"),
    ] {
        net.members.push(MemberReport {
            endpoint_id: id.into(),
            hostname: Some(id.into()),
            online: state != "offline",
            overlay_address_v4: Some("192.168.254.251".into()),
            ..Default::default()
        });
        if state != "offline" {
            net.peers.push(PeerReport {
                endpoint_id: id.into(),
                path: DataPathReport::Relayed {
                    hops: 2,
                    via: "another".into(),
                },
                data_rtt_ms: matches!(state, "ready" | "idle").then_some(37),
                data_error: match state {
                    "waiting" => Some(tsunagi::agent::DATA_CONNECTING.into()),
                    "error" => Some("Carrier unavailable".into()),
                    "control only" => Some(tsunagi::agent::DATA_DISABLED.into()),
                    _ => None,
                },
                agent_version: Some("1.0.4".into()),
                ..Default::default()
            });
        }
    }
    let mut overlay_peers = vec![OverlayPeerReport {
        endpoint_id: "alpha".into(),
        handshake_secs_ago: Some(2),
        tx_bytes: 2048,
        rx_bytes: 512,
        ..Default::default()
    }];
    // Only the reachable peer with a healthy path may show Idle. A problem
    // or an offline observation takes precedence over quiet IP counters.
    overlay_peers.extend(["bravo", "charlie", "delta", "echo", "foxtrot"].map(|id| {
        OverlayPeerReport {
            endpoint_id: id.into(),
            idle: true,
            handshake_secs_ago: Some(8),
            ..Default::default()
        }
    }));
    net.overlay = Some(OverlayReport {
        peers: overlay_peers,
        ..Default::default()
    });
    let draw = |size, time, events| {
        frame(&ctx, size, time, events, |ctx| {
            devices::show(
                ctx,
                &ReadOnly,
                &mut Unit::Bytes,
                (&mut None, &mut None),
                &net,
                "self",
                &Traffic::default(),
            )
        })
    };
    let portrait = egui::vec2(360., 740.);
    draw(portrait, 0., vec![]);
    let pos = label(&draw(portrait, 0.1, vec![]), "alpha")
        .unwrap()
        .center();
    draw(
        portrait,
        0.2,
        vec![Event::PointerMoved(pos), press(pos, true)],
    );
    draw(portrait, 0.3, vec![press(pos, false)]);
    for (index, width) in [580., 740., 960.].into_iter().enumerate() {
        let size = egui::vec2(width, 360.);
        let time = 1. + index as f64;
        draw(size, time, vec![]);
        let out = draw(size, time + 0.1, vec![]);
        for text in [
            "bytes (TX / RX)",
            "2.0 kB / 512 B",
            "Ready",
            "Idle",
            "Waiting",
            "Error",
            "Offline",
            "Control only",
            "Endpoint ID",
        ] {
            let rect = label(&out, text).unwrap_or_else(|| panic!("missing {text} at {width}"));
            assert!(
                rect.left() >= 0. && rect.right() <= width,
                "{text} exceeds {width}: {rect:?}"
            );
        }
    }
    assert!(label(&draw(portrait, 4., vec![]), "Endpoint ID").is_some());
}

#[test]
fn compact_roster_reserves_the_full_tx_rx_pair_as_counters_grow() {
    use egui::os::OperatingSystem::{Android, Mac};

    for (os, width, font_size, density) in [
        (Android, 480., 13., 1.),
        (Mac, 600., 13., 2.),
        (Mac, 740., 13., 1.),
        (Android, 800., 19., 2.625),
    ] {
        let ctx = Context::default();
        ctx.set_os(os);
        ctx.set_fonts(crate::app_fonts());
        ctx.style_mut(|style| {
            style
                .text_styles
                .insert(egui::TextStyle::Body, egui::FontId::proportional(font_size));
        });
        let mut net = NetworkReport {
            name: "lab".into(),
            peers: vec![PeerReport {
                endpoint_id: "alpha".into(),
                hostname: Some("alpha".into()),
                agent_version: Some("1.0.6".into()),
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(width, 320.))),
            ..Default::default()
        };
        input
            .viewports
            .get_mut(&egui::ViewportId::ROOT)
            .unwrap()
            .native_pixels_per_point = Some(density);
        let mut first_cell = None;
        for (mut unit, tx, rx, expected) in [
            (Unit::Bytes, 0, 0, "0 B / 0 B"),
            (Unit::Bytes, 293_069, 294_400, "286.2 kB / 287.5 kB"),
            (
                Unit::Bytes,
                (1 << 30) - 1,
                (1 << 20) - 1,
                "1024.0 MB / 1024.0 kB",
            ),
            (Unit::Bytes, u64::MAX, 1 << 50, "16.0 EB / 1.0 PB"),
            (Unit::Packets, 1_234_567, 7_654_321, "1234567 / 7654321"),
            (
                Unit::Packets,
                u64::MAX,
                u64::MAX - 1,
                "18446744073709551615 / 18446744073709551614",
            ),
        ] {
            net.overlay = Some(OverlayReport {
                peers: vec![OverlayPeerReport {
                    endpoint_id: "alpha".into(),
                    tx_bytes: tx,
                    rx_bytes: rx,
                    tx_packets: tx,
                    rx_packets: rx,
                    ..Default::default()
                }],
                ..Default::default()
            });
            let output = ctx.run(input.clone(), |ctx| {
                devices::show(
                    ctx,
                    &ReadOnly,
                    &mut unit,
                    (&mut None, &mut None),
                    &net,
                    "self",
                    &Traffic::default(),
                );
            });
            let (text, cell) = output
                .shapes
                .iter()
                .find_map(|s| match &s.shape {
                    egui::Shape::Text(t) if t.galley.text() == expected => Some((t, s.clip_rect)),
                    _ => None,
                })
                .unwrap_or_else(|| panic!("missing {expected} at {width}"));
            assert!(!text.galley.elided, "{expected} truncated at {width}");
            assert!(
                cell.contains_rect(text.visual_bounding_rect()),
                "{expected} clipped"
            );
            assert!(cell.left() >= 0. && cell.right() <= width);
            if unit == Unit::Bytes {
                let bounds = (cell.left(), cell.right());
                assert_eq!(*first_cell.get_or_insert(bounds), bounds);
            }
            assert!(label(&output, "alpha").unwrap().right() <= cell.left());
            let disclosure = label(&output, icon::CARET_RIGHT).unwrap();
            assert!(cell.right() <= disclosure.left() && disclosure.right() <= width);
            if let Some(version) = label(&output, "v1.0.6") {
                assert!(cell.right() <= version.left() && version.right() <= disclosure.left());
            }
        }
    }
}

#[test]
fn desktop_full_table_survives_long_names_and_compact_exit_icon_starts_and_stops() {
    use std::cell::RefCell;
    #[derive(Default)]
    struct Actions(RefCell<Vec<Command>>);
    impl Client for Actions {
        fn busy(&self) -> bool {
            false
        }
        fn send(&self, command: Command) {
            self.0.borrow_mut().push(command);
        }
    }
    let client = Actions::default();
    let mut net = NetworkReport {
        active: true,
        name: "lab".into(),
        network_id: "lab-id".into(),
        peers: vec![PeerReport {
            endpoint_id: "gw-device".into(),
            hostname: Some("a-long-gateway-name-repeated".repeat(3)),
            exit_node: true,
            ..Default::default()
        }],
        ..Default::default()
    };
    for (width, full, stopping) in [
        (1230., true, false),
        (990., true, false),
        (640., false, false),
        (640., false, true),
    ] {
        let ctx = Context::default();
        ctx.set_os(egui::os::OperatingSystem::Mac);
        ctx.set_fonts(crate::app_fonts());
        net.exit.via = stopping.then(|| "gw-device".into());
        let mut pending = None;
        let mut draw = |time, events| {
            frame(&ctx, egui::vec2(width, 680.), time, events, |ctx| {
                devices::show(
                    ctx,
                    &client,
                    &mut Unit::Bytes,
                    (&mut pending, &mut None),
                    &net,
                    "local",
                    &Traffic::default(),
                )
            })
        };
        draw(0., vec![]);
        let out = draw(0.1, vec![]);
        assert_eq!(
            label(&out, "RTT data / control").is_some(),
            full,
            "width {width}"
        );
        let at = label(&out, icon::SIGN_OUT).unwrap().center();
        draw(0.2, vec![Event::PointerMoved(at), press(at, true)]);
        draw(0.3, vec![press(at, false)]);
        draw(0.4, vec![]);
        let out = draw(0.5, vec![]);
        let accept = label(&out, if stopping { "Stop" } else { "Use" })
            .expect("confirmation")
            .center();
        assert!(label(&out, "Endpoint ID").is_none());
        draw(0.6, vec![Event::PointerMoved(accept), press(accept, true)]);
        draw(0.7, vec![press(accept, false)]);
        assert!(
            matches!(client.0.borrow_mut().pop(),Some(Command::SetExitNode { network_id,peer }) if network_id=="lab-id" && peer.as_deref()==(!stopping).then_some("gw-device"))
        );
    }
}

#[test]
fn collapsed_vpn_keeps_its_address_as_peers_reconnect() {
    let ctx = Context::default();
    ctx.set_fonts(crate::app_fonts());
    let mut state = home::UiState::default();
    let report = tsunagi::ipc::StatusReport::default();
    let address = "10.78.107.201";
    let mut network = NetworkReport {
        name: "vpn".into(),
        active: true,
        overlay: Some(OverlayReport {
            address: Some(address.into()),
            ..Default::default()
        }),
        members: (0..14)
            .map(|i| MemberReport {
                endpoint_id: format!("peer-{i}"),
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    };
    for width in [320., 359.] {
        for online in [1, 9, 10, 12, 14] {
            for (i, member) in network.members.iter_mut().enumerate() {
                member.online = i < online;
            }
            let out = frame(
                &ctx,
                egui::vec2(width, 240.),
                online as f64,
                vec![],
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        home::draw_network(
                            ui,
                            &ReadOnly,
                            &mut state,
                            &Traffic::default(),
                            &network,
                            &report,
                            true,
                        );
                    });
                },
            );
            let name = label(&out, "vpn").unwrap();
            let address = label(&out, address).expect("the local address stays visible");
            let count = label(&out, &format!("{} {online}/14", icon::DEVICES)).unwrap();
            assert!(name.right() < address.left() && address.right() < count.left());
            assert!(count.right() <= width);
        }
    }
}

#[test]
fn expanded_demo_tile_uses_both_edges_and_keeps_each_value_on_one_line() {
    let net = NetworkReport {
        name: "ai-relay-demo".into(),
        network_id: "7ebchugqlesu-test".into(),
        range: Some("10.249.2.0/24".into()),
        active: true,
        overlay: Some(OverlayReport {
            address: Some("10.249.2.30".into()),
            ..Default::default()
        }),
        ..Default::default()
    };
    for width in [245., 288., 360., 600.] {
        let ctx = Context::default();
        ctx.set_fonts(crate::app_fonts());
        let mut state = home::UiState::default();
        let mut draw = |time, events| {
            frame(&ctx, egui::vec2(width, 500.), time, events, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    home::draw_network(
                        ui,
                        &ReadOnly,
                        &mut state,
                        &Traffic::default(),
                        &net,
                        &Default::default(),
                        true,
                    );
                    assert!(ui.min_rect().right() <= width);
                });
            })
        };
        let closed = draw(0., vec![]);
        let at = label(&closed, &net.name).unwrap().center();
        draw(0.1, vec![Event::PointerMoved(at), press(at, true)]);
        draw(0.2, vec![press(at, false)]);
        let open = draw(0.3, vec![]);
        let titles: Vec<_> = open
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == net.name => Some(t),
                _ => None,
            })
            .collect();
        assert_eq!(titles.len(), 1);
        assert!(!titles[0].galley.elided);
        if width >= 288. {
            assert!(
                (label(&open, &format!("{} Active", icon::CHECK))
                    .unwrap()
                    .center()
                    .y
                    - label(&open, "Leave").unwrap().center().y)
                    .abs()
                    < 3.
            );
        }
        for (value, action) in [
            ("7ebchugqlesu…", "Copy secret"),
            ("10.249.2.0/24", "VIP"),
            ("10.249.2.30", "Devices"),
        ] {
            let field = label(&open, value).unwrap();
            let action = label(&open, action).unwrap();
            assert!((field.center().y - action.center().y).abs() < 3.);
            assert!(field.right() < action.left() && action.center().x > width * 0.6);
            assert!(!open.shapes.iter().any(|s| matches!(&s.shape, egui::Shape::Rect(r)
                if r.fill != egui::Color32::TRANSPARENT && r.rect.contains(action.center()) && r.rect.height() < 30.)),
                "action text has a button background");
        }
        let id = label(&open, "7ebchugqlesu…").unwrap().center();
        draw(0.4, vec![Event::PointerMoved(id), press(id, true)]);
        let copied = draw(0.5, vec![press(id, false)]);
        assert!(copied.platform_output.commands.iter().any(
            |cmd| matches!(cmd, egui::OutputCommand::CopyText(value) if value == &net.network_id)
        ));
        let devices = label(&copied, "Devices").unwrap().center();
        draw(
            0.6,
            vec![Event::PointerMoved(devices), press(devices, true)],
        );
        draw(0.7, vec![press(devices, false)]);
        assert!(state.open_devices.contains(&net.network_id));
    }
}

#[test]
fn exit_users_scroll_a_row_inside_the_existing_card_and_disappear_on_deselection() {
    for (width, os) in [
        (288., egui::os::OperatingSystem::Windows),
        (360., egui::os::OperatingSystem::Android),
        (860., egui::os::OperatingSystem::Mac),
    ] {
        let ctx = Context::default();
        ctx.set_fonts(crate::app_fonts());
        ctx.set_os(os);
        let mut state = home::UiState::default();
        let mut network = NetworkReport {
            name: "office".into(),
            network_id: "lab".into(),
            active: true,
            range: Some("10.2.3.0/24".into()),
            overlay: Some(OverlayReport {
                address: Some("10.2.3.4".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        for i in 0..12 {
            network.peers.push(PeerReport {
                endpoint_id: format!("public-{i:02}"),
                hostname: Some(format!("peer-{i:02}")),
                ..Default::default()
            });
        }
        network.exit.offering = true;
        network.exit.forwarding = Some(true);
        network.exit.offer_rules = Some(tsunagi::ipc::RuleSetReport {
            ok: true,
            detail: "ok".into(),
        });
        let report = tsunagi::ipc::StatusReport::default();
        let mut draw = |net: &NetworkReport, time, events| {
            let mut height = 0.;
            let out = frame(&ctx, egui::vec2(width, 720.), time, events, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    home::draw_network(
                        ui,
                        &ReadOnly,
                        &mut state,
                        &Traffic::default(),
                        net,
                        &report,
                        true,
                    );
                    height = ui.min_rect().height();
                    assert!(ui.min_rect().right() <= width);
                });
            });
            (out, height)
        };
        draw(&network, 0., vec![]);
        let (folded, _) = draw(&network, 0.1, vec![]);
        let title = label(&folded, "office").unwrap().center();
        draw(
            &network,
            0.2,
            vec![Event::PointerMoved(title), press(title, true)],
        );
        draw(&network, 0.3, vec![press(title, false)]);
        let (empty, baseline) = draw(&network, 0.4, vec![]);
        assert!(label(&empty, "peer-00").is_none());
        let address_icon = if os == egui::os::OperatingSystem::Android {
            icon::DEVICE_MOBILE
        } else {
            icon::LAPTOP
        };
        for (glyph, value) in [
            (icon::HASH, "lab"),
            (icon::TREE_STRUCTURE, "10.2.3.0/24"),
            (address_icon, "10.2.3.4"),
        ] {
            let marker = label(&empty, glyph).unwrap();
            let cell = empty
                .shapes
                .iter()
                .filter_map(|s| match &s.shape {
                    egui::Shape::Text(t) if t.galley.text() == value => {
                        Some(t.visual_bounding_rect())
                    }
                    _ => None,
                })
                .find(|cell| (cell.center().y - marker.center().y).abs() < 5.)
                .unwrap();
            let gap = cell.left() - marker.right();
            assert!(
                (1.0..=7.0).contains(&gap),
                "{value} has a {gap} pt icon gap"
            );
        }
        network.peers[0].uses_our_exit = true;
        let (one, h) = draw(&network, 0.5, vec![]);
        assert!(label(&one, "1 exit user").is_some() && label(&one, "peer-00").is_some());
        assert!((h - baseline).abs() < 1.);
        for p in &mut network.peers {
            p.uses_our_exit = true;
        }
        let (many, h) = draw(&network, 0.6, vec![]);
        assert!(label(&many, "12 exit users").is_some());
        assert!((h - baseline).abs() < 1.);
        let first = label(&many, "peer-00").unwrap();
        let heading = label(&many, "12 exit users").unwrap();
        assert!(
            heading.left() > width * 0.4,
            "exit users sit beside the traffic chart"
        );
        assert!(
            (first.left() - heading.left()).abs() < 3.,
            "roster names align with the heading"
        );
        let row = label(&many, "peer-01").unwrap().top() - first.top();
        let down = many
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == icon::CARET_DOWN => {
                    Some(t.visual_bounding_rect())
                }
                _ => None,
            })
            .max_by(|a, b| a.left().total_cmp(&b.left()))
            .unwrap()
            .center();
        assert!((down.y - heading.center().y).abs() < 3. && down.x - first.left() < 160.);
        draw(
            &network,
            0.7,
            vec![Event::PointerMoved(down), press(down, true)],
        );
        draw(&network, 0.8, vec![press(down, false)]);
        let (scrolled, h) = draw(&network, 0.9, vec![]);
        assert!((label(&scrolled, "peer-01").unwrap().top() - first.top()).abs() < 1. && row > 10.);
        assert!((h - baseline).abs() < 1.);
        for p in &mut network.peers {
            p.uses_our_exit = false;
        }
        let (empty, h) = draw(&network, 1., vec![]);
        assert!(label(&empty, "peer-01").is_none());
        assert!((h - baseline).abs() < 1.);
    }
}

#[test]
fn protocol_groups_toggle_in_one_command_and_fit_on_a_phone() {
    use std::cell::RefCell;
    use tsunagi::ipc::{ProtocolReport, StatusReport};
    #[derive(Default)]
    struct Edits(RefCell<Vec<Vec<String>>>);
    impl Client for Edits {
        fn busy(&self) -> bool {
            false
        }
        fn send(&self, command: Command) {
            let Command::SetProtocols {
                network_id,
                protocols,
            } = command
            else {
                panic!("unexpected action")
            };
            assert_eq!(network_id, "lab");
            self.0.borrow_mut().push(protocols);
        }
    }
    let edits = Edits::default();
    let ctx = Context::default();
    ctx.set_os(egui::os::OperatingSystem::Android);
    ctx.set_fonts(crate::app_fonts());
    ctx.style_mut(|s| s.animation_time = 0.);
    let mut state = home::UiState::default();
    let report = StatusReport {
        available_protocols: [
            ("Native", "tcp-tls", "TCP + TLS"),
            ("Shoes", "vless-xhttp", "VLESS + XHTTP"),
            ("Shoes", "ss2022", "Shadowsocks 2022"),
        ]
        .map(|(group, name, label)| ProtocolReport {
            group: group.into(),
            name: name.into(),
            label: label.into(),
            summary: format!("Details for {label}"),
        })
        .into(),
        ..Default::default()
    };
    let selected = RefCell::new(vec!["tcp-tls".into(), "ss2022".into()]);
    let mut draw = |time, events| {
        frame(&ctx, egui::vec2(320., 700.), time, events, |ctx| {
            let network = NetworkReport {
                network_id: "lab".into(),
                protocols: selected.borrow().clone(),
                ..Default::default()
            };
            egui::CentralPanel::default().show(ctx, |ui| {
                home::draw_network_details(
                    ui,
                    &edits,
                    &mut state,
                    &Traffic::default(),
                    &network,
                    &report,
                    false,
                )
            });
        })
    };
    draw(0., vec![]);
    let out = draw(0.1, vec![]);
    let at = label(&out, "Data transports  2/3").unwrap().center();
    draw(0.2, vec![Event::PointerMoved(at), press(at, true)]);
    draw(0.3, vec![press(at, false)]);
    let out = draw(0.4, vec![]);
    let group = label(&out, &format!("{} Shoes", icon::MINUS)).unwrap();
    for (step, expected) in [
        vec!["tcp-tls", "ss2022", "vless-xhttp"],
        vec!["tcp-tls"],
        vec!["tcp-tls", "vless-xhttp", "ss2022"],
    ]
    .into_iter()
    .enumerate()
    {
        let at = group.center();
        let t = 1. + step as f64;
        draw(t, vec![Event::PointerMoved(at), press(at, true)]);
        draw(t + 0.1, vec![press(at, false)]);
        let received = std::mem::take(&mut *edits.0.borrow_mut());
        assert_eq!(received, [expected]);
        *selected.borrow_mut() = received[0].clone();
        draw(t + 0.2, vec![]);
    }
    // The disclosure arrow is immediately before the independent state link.
    let at = egui::pos2(group.left() - 14., group.center().y);
    draw(5., vec![Event::PointerMoved(at), press(at, true)]);
    draw(5.1, vec![press(at, false)]);
    let out = draw(5.2, vec![]);
    assert!(
        label(&out, &format!("{} Shadowsocks 2022", icon::CHECK))
            .unwrap()
            .right()
            < 320.
    );
    assert!(label(&out, "Details for VLESS + XHTTP").is_none());
    let info = label(&out, icon::INFO).unwrap().center();
    draw(5.3, vec![Event::PointerMoved(info), press(info, true)]);
    draw(5.4, vec![press(info, false)]);
    assert!(label(&draw(5.5, vec![]), "Details for VLESS + XHTTP").is_some());
    assert!(edits.0.borrow().is_empty());
}

#[test]
fn both_shells_can_mount_and_remove_a_third_application() {
    use crate::{Extensions, deck::*};
    struct Demo(&'static str);
    impl PluginUi for Demo {
        fn id(&self) -> &'static str {
            self.0
        }
        fn home(&mut self, tiles: &mut Tiles<'_>) {
            tiles.tile("timeline", |ui| ui.label("Timeline"));
        }
        fn screen(&mut self, _: &egui::Context, _: &Screen) -> bool {
            true
        }
    }
    static PHOTOS: Manifest = Manifest {
        id: "photos",
        name: "Photos",
        description: "A shared photo library.",
        tools: &[],
    };
    let mut extensions = Extensions::default();
    assert!(extensions.register(&PHOTOS, Box::new(Demo("photos"))));
    assert!(!extensions.register(&PHOTOS, Box::new(Demo("photos"))));
    let off = tsunagi::identity::Plugins {
        vpn: false,
        airs: false,
    };
    let mut vpn = Demo("vpn");
    let mut airs = Demo("airs");
    assert_eq!(
        extensions.mounted(off, &mut airs, &mut vpn)[0].id(),
        "photos"
    );
    extensions.unregister("photos");
    assert!(extensions.mounted(off, &mut airs, &mut vpn).is_empty());
}

#[test]
fn about_shows_the_private_group_and_local_subscriptions() {
    use crate::{Extensions, about, client::Snapshot};
    use tsunagi::identity::{DeviceGroup, GroupDevice, Plugins};
    let ctx = Context::default();
    ctx.set_fonts(crate::app_fonts());
    let mut group = DeviceGroup {
        plugins: Plugins {
            vpn: false,
            airs: true,
        },
        ..Default::default()
    };
    let mut snapshot = Snapshot {
        status: Some(Ok(tsunagi::ipc::StatusReport {
            hostname: "Atlas".into(),
            networks: vec![NetworkReport {
                peers: vec![PeerReport::default()],
                ..Default::default()
            }],
            ..Default::default()
        }
        .into())),
        ..Default::default()
    };
    let frame = |snapshot: &Snapshot| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(340., 650.))),
                ..Default::default()
            },
            |ctx| about::show(ctx, None, snapshot, &Extensions::default()),
        )
    };
    snapshot.group = Some(Ok(group.clone().into()));
    let solo = frame(&snapshot);
    for text in [
        "Atlas",
        "This device only",
        "VPN",
        "Disabled",
        "Airs",
        "Enabled",
    ] {
        assert!(label(&solo, text).is_some(), "Missing {text}");
    }
    group.members.push(GroupDevice {
        id: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
            .parse()
            .unwrap(),
        name: "Sora".into(),
        online: false,
    });
    snapshot.group = Some(Ok(group.into()));
    assert!(label(&frame(&snapshot), "1 of 2 devices online").is_some());
    snapshot.status = Some(Err("Agent stopped".into()));
    let offline = frame(&snapshot);
    assert!(label(&offline, "Agent unavailable").is_some());
    assert!(label(&offline, "Enabled").is_none());
}
