#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
use std::sync::Arc;
use tsunagi_ai::{Measurement, Model, Snapshot};

fn endpoint(peer: &str, id: &str) -> EndpointRow {
    EndpointRow {
        peer: peer.into(),
        peer_name: peer.into(),
        id: id.into(),
        name: "Chat".into(),
        badge: tsunagi::ai::EndpointBadge::Remote,
        online: true,
        published: true,
        address: None,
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
    for width in [380., 760.] {
        let ctx = egui::Context::default();
        let a = endpoint("Laptop", "a");
        let b = endpoint("Server", "b");
        let mut state = Network {
            view: Some(Arc::new(Snapshot {
                rows: vec![a, b],
                mine: vec![],
                gateway: String::new(),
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
                    assert!(show(ui, &mut state).is_none());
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
        for expected in ["demo-chat", "Test", "Copy URL"] {
            assert!(text.contains(&expected), "{width}: {text:?}");
        }
        assert_eq!(
            state.selected.as_deref(),
            Some("http://127.0.0.1/n/Server/b/v1")
        );
        assert!(!text.contains(&"API key"));
    }
}
