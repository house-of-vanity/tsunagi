#![allow(clippy::unwrap_used, clippy::panic)]
use super::*;
use tsunagi_ui::ai::Editor;
use zeroize::Zeroizing;

fn snapshot(active: tsunagi::iroh_types::EndpointId) -> Snapshot {
    Snapshot {
        profiles: Profiles {
            active,
            entries: vec![tsunagi::identity::ProfileInfo {
                id: active,
                name: "Default · phone".into(),
            }],
        },
        ai: tsunagi_ai::Snapshot {
            profile: active.to_string(),
            device: active.to_string(),
            devices: vec![],
            networks: vec![],
            workspace_key: None,
            installations: vec![],
            mine: vec![],
            rows: vec![],
            gateway: String::new(),
            local_api: None,
            api_error: None,
        },
    }
}
fn ready(result: Result<Snapshot, String>) -> Response {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let _ = tx.send(result);
    rx
}
fn position(frame: &egui::FullOutput, text: &str) -> egui::Pos2 {
    frame
        .shapes
        .iter()
        .find_map(|s| match &s.shape {
            egui::Shape::Text(t) if t.galley.text().contains(text) => {
                Some(t.visual_bounding_rect().center())
            }
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing {text}"))
}
fn click(pos: egui::Pos2, pressed: bool) -> Vec<egui::Event> {
    vec![
        egui::Event::PointerMoved(pos),
        egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        },
    ]
}

#[test]
fn main_screen_opens_ai_settings_and_profile_choices_on_portrait_and_landscape() {
    use crate::{
        service::State,
        view::{Phone, configure},
    };
    for (width, height) in [(320., 640.), (720., 360.)] {
        let ctx = egui::Context::default();
        configure(&ctx);
        let mut phone = Phone::default();
        let peer = tsunagi::DeviceIdentity::generate().endpoint_id();
        phone.poll_settings(|_| ready(Ok(snapshot(peer))));
        phone.poll_settings(|_| panic!("unexpected refresh"));
        let state = State::Ready(
            std::sync::Arc::new(tsunagi::ipc::StatusReport::default()),
            Instant::now(),
        );
        let draw = |phone: &mut Phone, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width, height),
                    )),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    phone.draw(ctx, &state, |_| panic!("unexpected network mutation"));
                },
            )
        };
        draw(&mut phone, vec![]);
        let frame = draw(&mut phone, vec![]);
        let profiles = position(&frame, "Default · phone");
        let settings = position(&frame, "AI settings");
        assert!(profiles.x < settings.x && settings.x < width && settings.y < 115.);
        for pressed in [true, false] {
            draw(&mut phone, click(profiles, pressed));
        }
        let frame = draw(&mut phone, vec![]);
        assert!(position(&frame, "Create profile").x < width);
        draw(
            &mut phone,
            vec![egui::Event::Key {
                key: egui::Key::Escape,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Default::default(),
            }],
        );
        for pressed in [true, false] {
            draw(&mut phone, click(settings, pressed));
        }
        let frame = draw(&mut phone, vec![]);
        let add = position(&frame, egui_phosphor::regular::PLUS);
        for pressed in [true, false] {
            draw(&mut phone, click(add, pressed));
        }
        let frame = draw(&mut phone, vec![]);
        assert!(position(&frame, "API base URL").x < width);
        assert!(phone.back().is_none());
        draw(&mut phone, vec![]);
        let frame = draw(&mut phone, vec![]);
        assert!(position(&frame, "AI settings").y < 115.);
    }
}

#[test]
fn tokenless_save_retains_a_failed_draft_and_clears_it_after_success_or_profile_change() {
    let ctx = egui::Context::default();
    let peer = tsunagi::DeviceIdentity::generate().endpoint_id();
    let mut settings = Settings {
        snapshot: Some(snapshot(peer)),
        checked: Some(Instant::now()),
        catalog: tsunagi_ui::ai::Catalog {
            manage: true,
            view: Some(std::sync::Arc::new(snapshot(peer).ai)),
            editor: Some(Editor {
                host: peer.to_string(),
                name: "llama.cpp".into(),
                address: "http://192.168.1.10:8080/v1".into(),
                ..Default::default()
            }),
            ..Default::default()
        },
        ..Default::default()
    };
    let draw = |settings: &mut Settings, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(360., 720.),
                )),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| settings.show(ui));
            },
        )
    };
    for success in [false, true] {
        draw(&mut settings, vec![]);
        let frame = draw(&mut settings, vec![]);
        let save = position(&frame, "Save endpoint");
        for pressed in [true, false] {
            draw(&mut settings, click(save, pressed));
        }
        settings.poll(|action| {
            let Action::Ai {
                profile,
                command: Command::Save { key, name, .. },
            } = action
            else {
                panic!("expected Save")
            };
            assert_eq!(profile, peer.to_string());
            assert_eq!(name, "llama.cpp");
            assert!(key.is_none());
            ready(if success {
                Ok(snapshot(peer))
            } else {
                Err("Endpoint unavailable".into())
            })
        });
        settings.poll(|_| panic!("unexpected refresh"));
        assert_eq!(settings.catalog.editor.is_none(), success);
        assert_eq!(settings.error.is_none(), success);
    }
    settings.catalog.editor = Some(Editor {
        key: Zeroizing::new("temporary secret".into()),
        ..Default::default()
    });
    settings.pending = Some(ready(Ok(snapshot(
        tsunagi::DeviceIdentity::generate().endpoint_id(),
    ))));
    settings.poll(|_| panic!("unexpected refresh"));
    assert!(settings.catalog.editor.is_none());
}

#[test]
fn phone_uses_the_shared_codex_and_claude_forms_and_routes_discovery_and_save_to_the_desktop() {
    use tsunagi_ai::codex_cli::{CliKind, CliStatus};
    for kind in [CliKind::Codex, CliKind::Claude] {
        for paired in [false, true] {
            let ctx = egui::Context::default();
            let profile = tsunagi::DeviceIdentity::generate().endpoint_id();
            let desktop = tsunagi::DeviceIdentity::generate()
                .endpoint_id()
                .to_string();
            let mut view = snapshot(profile);
            if paired {
                view.ai.devices.push((desktop.clone(), "Desktop".into()));
            }
            let mut settings = Settings {
                catalog: tsunagi_ui::ai::Catalog {
                    manage: true,
                    view: Some(std::sync::Arc::new(view.ai.clone())),
                    editor: Some(Editor {
                        codex: true,
                        cli: kind,
                        name: "My CLI".into(),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                snapshot: Some(view),
                checked: Some(Instant::now()),
                ..Default::default()
            };
            let draw = |settings: &mut Settings, events| {
                ctx.run(
                    egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(360., 720.),
                        )),
                        events,
                        ..Default::default()
                    },
                    |ctx| {
                        egui::CentralPanel::default().show(ctx, |ui| settings.show(ui));
                    },
                )
            };
            draw(&mut settings, vec![]);
            let frame = draw(&mut settings, vec![]);
            if !paired {
                let save = position(&frame, "Save endpoint");
                for pressed in [true, false] {
                    draw(&mut settings, click(save, pressed));
                }
                assert!(settings.action.is_none());
                assert_eq!(
                    settings.catalog.editor.as_ref().unwrap().host,
                    profile.to_string()
                );
                continue;
            }
            let scan = position(&frame, "Find installed CLI");
            for pressed in [true, false] {
                draw(&mut settings, click(scan, pressed));
            }
            settings.poll(|action| {
                let Action::Ai {
                    profile: expected,
                    command: Command::OnDevice { peer, command },
                } = action
                else {
                    panic!("expected a remote scan")
                };
                assert_eq!(expected, profile.to_string());
                assert_eq!(peer, desktop);
                assert!(matches!(
                    (kind, *command),
                    (CliKind::Codex, Command::ScanCodex) | (CliKind::Claude, Command::ScanClaude)
                ));
                let mut result = snapshot(profile);
                result.ai.devices.push((desktop.clone(), "Desktop".into()));
                result
                    .ai
                    .installations
                    .push(("/usr/bin/selected-cli".into(), CliStatus::SignedIn));
                ready(Ok(result))
            });
            settings.poll(|_| panic!("unexpected refresh"));
            let frame = draw(&mut settings, vec![]);
            let selected = position(&frame, "/usr/bin/selected-cli");
            for pressed in [true, false] {
                draw(&mut settings, click(selected, pressed));
            }
            let frame = draw(&mut settings, vec![]);
            let save = position(&frame, "Save endpoint");
            for pressed in [true, false] {
                draw(&mut settings, click(save, pressed));
            }
            settings.poll(|action| {
                let Action::Ai {
                    command: Command::OnDevice { peer, command },
                    ..
                } = action
                else {
                    panic!("expected a remote save")
                };
                assert_eq!(peer, desktop);
                let Command::Save {
                    codex,
                    cli,
                    address,
                    key,
                    ..
                } = *command
                else {
                    panic!("expected Save")
                };
                assert!(codex);
                assert_eq!(cli, kind);
                assert_eq!(address, "/usr/bin/selected-cli");
                assert!(key.is_none());
                ready(Err("Desktop disconnected".into()))
            });
            settings.poll(|_| panic!("unexpected refresh"));
            assert!(settings.catalog.editor.is_some());
            assert!(settings.error().unwrap().contains("disconnected"));
        }
    }
}
