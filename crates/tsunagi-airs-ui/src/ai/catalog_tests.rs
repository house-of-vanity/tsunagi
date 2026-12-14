#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
type Network = crate::ai::Catalog;
use std::sync::Arc;
use tsunagi_ai::{Measurement, Model, Snapshot};

#[test]
fn endpoint_tiles_show_host_capacity_and_availability_without_opening_details() {
    let ctx = egui::Context::default();
    ctx.set_fonts(crate::app_fonts());
    let mut row = endpoint("Laptop", "a");
    for online in [false, true] {
        row.online = online;
        let out = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let tile = endpoint_tile(ui, &row, true, true, 240.);
                assert!(tile.rect.height() <= 64.);
            });
        });
        let text: Vec<_> = out
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some(t.galley.text()),
                _ => None,
            })
            .collect();
        assert!(text.contains(&"Laptop"));
        assert!(text.iter().any(|t| t.contains('1')));
        assert!(text.contains(&if online {
            icon::CHECK_CIRCLE
        } else {
            icon::PLUG
        }));
    }
}

#[test]
fn only_the_owner_view_checks_codex_and_refreshes_do_not_repeat_it() {
    let mut row = endpoint("Desktop", "id");
    row.badge = EndpointBadge::Local;
    row.address = Some("127.0.0.1:1234".into());
    let mut state = Network::default();
    let ctx = egui::Context::default();
    let _ = ctx.run(Default::default(), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            assert!(detail(ui, &mut state, &row).is_none());
            state.manage = true;
            assert!(
                matches!(detail(ui,&mut state,&row),Some(Command::CodexStatus {id}) if id == row.id)
            );
            state.worker_status = Some(super::super::WorkerCheck {
                url: row.url.clone(),
                address: row.address.clone(),
                status: None,
            });
            assert!(detail(ui, &mut state, &row).is_none());
            row.address = Some("127.0.0.1:4567".into());
            assert!(matches!(
                detail(ui, &mut state, &row),
                Some(Command::CodexStatus { .. })
            ));
        });
    });
}

fn endpoint(peer: &str, id: &str) -> EndpointRow {
    EndpointRow {
        peer: peer.into(),
        peer_name: peer.into(),
        id: id.into(),
        name: "Chat".into(),
        badge: tsunagi::ai::EndpointBadge::Remote,
        online: true,
        published: true,
        cli: Default::default(),
        publications: vec![],
        address: None,
        codex_status: None,
        api_url: None,
        url: format!("http://127.0.0.1/n/{peer}/{id}/v1"),
        models: vec![Model {
            id: "demo-chat".into(),
            kind: "llm".into(),
            test: Measurement::default(),
        }],
    }
}

#[test]
fn opening_a_peer_shows_its_models_and_never_opens_the_provider_editor() {
    for (width, activated) in [(380., false), (760., false), (380., true), (760., true)] {
        let ctx = egui::Context::default();
        let a = endpoint("Laptop", "a");
        let mut b = endpoint("Server", "b");
        if activated {
            b.api_url = Some("http://127.0.0.1:8123/api/server-b/v1".into());
        }
        let mut state = Network {
            view: Some(Arc::new(Snapshot {
                profile: Default::default(),
                device: Default::default(),
                devices: vec![],
                workspace_key: None,
                installations: vec![],
                networks: vec![],
                rows: vec![a, b],
                mine: vec![],
                gateway: String::new(),
                local_api: None,
                api_error: None,
            })),
            filter: Some("Server".into()),
            ..Default::default()
        };
        let out = ctx.run(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(width, 480.),
                )),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    assert!(show(ui, &mut state, true).is_none());
                });
            },
        );
        let text: Vec<_> = out
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some(t.galley.text()),
                _ => None,
            })
            .collect();
        for expected in ["demo-chat", icon::PLAY, "Activate API"] {
            assert!(text.contains(&expected), "{width}: {text:?}");
        }
        assert_eq!(
            state.selected.as_deref(),
            Some("http://127.0.0.1/n/Server/b/v1")
        );
        assert_eq!(text.contains(&icon::COPY), activated);
        assert!(!text.contains(&"API key"));
    }
}
