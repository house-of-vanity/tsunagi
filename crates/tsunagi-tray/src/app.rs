//! The eframe application behind the window: the main view, the per-network
//! devices windows, and the agent worker.
//!
//! It runs in its own process, started by the tray when the user chooses Open
//! and gone when the window is closed. The tray, which has to outlive the
//! window, lives in the other process; see [`crate::tray`].

#[cfg(test)]
use std::sync::Arc;

use eframe::egui;

use crate::about;
use crate::agent::AgentClient;
use crate::stats::Traffic;
use crate::ui::{self, UiState};

use tsunagi_ui::app_fonts;

#[derive(Default)]
struct Views {
    profile: Option<String>,
    state: UiState,
    traffic: Traffic,
}

/// The window's state.
pub(crate) struct App {
    agent: AgentClient,
    runtime: tokio::runtime::Handle,
    views: Views,
    title_host: String,
    windows: ui::Windows,
    /// The snapshot generation last folded into `traffic`.
    sampled: u64,
}

impl App {
    /// Builds the app: resolves the socket and starts the worker.
    pub(crate) fn new(
        cc: &eframe::CreationContext<'_>,
        runtime: tokio::runtime::Handle,
    ) -> Result<Self, String> {
        let ctx = cc.egui_ctx.clone();
        // Add the Phosphor icon glyphs to the font set so the icon buttons
        // render instead of showing as tofu.
        ctx.set_fonts(app_fonts());

        let agent = AgentClient::spawn(&runtime, ctx);
        Ok(Self {
            agent,
            runtime,
            views: Default::default(),
            title_host: String::new(),
            windows: Default::default(),
            sampled: 0,
        })
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let snapshot = self.agent.snapshot();
        let views = &mut self.views;
        if let Some(Ok(report)) = &snapshot.status
            && report.hostname != self.title_host
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(format!(
                "Tsunagi · {}",
                report.hostname
            )));
            self.title_host.clone_from(&report.hostname);
        }
        if let Some(Ok(profiles)) = &snapshot.profiles {
            let active = profiles.active.to_string();
            if views.profile.as_ref().is_some_and(|p| *p != active) {
                let unit = views.state.unit;
                *views = Views::default();
                views.state.unit = unit;
                self.windows = Default::default();
                self.agent.ai = crate::ai::AiUi::new(&self.runtime);
            }
            views.profile = Some(active);
        }
        let Views { state, traffic, .. } = views;
        if snapshot.generation != self.sampled
            && let (Some(Ok(report)), Some(at)) = (&snapshot.status, snapshot.at)
        {
            traffic.observe(report, at);
            self.sampled = snapshot.generation;
        }
        ui::draw(
            ctx,
            &self.agent,
            state,
            &snapshot,
            traffic,
            &mut self.windows,
            &self.runtime,
        );
        tsunagi_ui::pairing::qr_window(
            ctx,
            snapshot
                .group
                .as_ref()
                .and_then(|r| r.as_ref().ok())
                .map(AsRef::as_ref),
            Some(
                egui::ViewportBuilder::default()
                    .with_app_id(crate::icon::APP_ID)
                    .with_icon(crate::icon::window()),
            ),
        );
        self.agent.ai.windows(ctx);
        Self::show_about_window(ctx, &self.agent, state, &snapshot);
        // A secret the worker fetched for the clipboard: copy it here, on the
        // UI thread that owns the clipboard, exactly once.
        if let Some(secret) = self.agent.take_pending_copy() {
            ctx.copy_text(secret);
        }
    }
}

impl App {
    /// Renders the About window while it is open.
    fn show_about_window(
        ctx: &egui::Context,
        agent: &AgentClient,
        state: &mut UiState,
        snapshot: &crate::agent::Snapshot,
    ) {
        if !state.about_open {
            return;
        }
        let builder = egui::ViewportBuilder::default()
            .with_title("About tsunagi")
            .with_app_id(crate::icon::APP_ID)
            .with_icon(crate::icon::window())
            .with_inner_size([490.0, 350.0])
            .with_min_inner_size([380.0, 280.0]);
        let socket = agent.socket();
        let keep = ctx.show_viewport_immediate(
            egui::ViewportId::from_hash_of("about"),
            builder,
            |vctx, _class| {
                let airs = snapshot
                    .profiles
                    .as_ref()
                    .and_then(|p| p.as_ref().ok())
                    .and_then(|p| agent.ai.status(&p.active.to_string()));
                about::show(vctx, Some(&socket), snapshot, airs);
                !vctx.input(|i| i.viewport().close_requested())
            },
        );
        if !keep {
            state.about_open = false;
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn home_reserves_four_tile_slots_and_caps_height_on_small_displays() {
        assert_eq!(super::ui::home_height(100., 40., Some(900.)), 260.);
        assert_eq!(super::ui::home_height(100., 40., Some(300.)), 220.);
    }

    #[test]
    fn compact_home_lists_networks_and_opens_join_only_from_the_header() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        for rows in [1, 3, 10] {
            let ctx = egui::Context::default();
            ctx.set_fonts(app_fonts());
            let agent = AgentClient::spawn(runtime.handle(), ctx.clone());
            let snapshot = crate::agent::Snapshot {
                status: Some(Ok(Arc::new(tsunagi::ipc::StatusReport {
                    networks: (0..rows)
                        .map(|i| tsunagi::ipc::NetworkReport {
                            network_id: format!("id{i}"),
                            name: format!("Net {i}"),
                            ..Default::default()
                        })
                        .collect(),
                    ..Default::default()
                }))),
                ..Default::default()
            };
            let mut state = UiState::default();
            let mut windows = ui::Windows::default();
            let mut frame = |height, events| {
                ctx.run(
                    egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(310., height),
                        )),
                        events,
                        ..Default::default()
                    },
                    |ctx| {
                        ui::draw(
                            ctx,
                            &agent,
                            &mut state,
                            &snapshot,
                            &Traffic::default(),
                            &mut windows,
                            runtime.handle(),
                        )
                    },
                )
            };
            let label = |out: &egui::FullOutput, value: &str| {
                out.shapes.iter().find_map(|s| match &s.shape {
                    egui::Shape::Text(t) if t.galley.text() == value => {
                        Some(t.visual_bounding_rect())
                    }
                    _ => None,
                })
            };
            let first = frame(300., vec![]);
            let h = first.viewport_output[&egui::ViewportId::ROOT]
                .commands
                .iter()
                .find_map(|v| match v {
                    egui::ViewportCommand::InnerSize(s) => Some(s.y),
                    _ => None,
                })
                .unwrap();
            let out = frame(h, vec![]);
            assert!(label(&out, "Plugins").is_some());
            for i in 0..rows.min(3) {
                let rect = label(&out, &format!("Net {i}")).unwrap();
                assert!(rect.left() >= 0. && rect.right() <= 310. && rect.bottom() <= h);
            }
            assert!(label(&out, "secret").is_none());
            let pos = label(&out, egui_phosphor::regular::PLUS).unwrap().center();
            for pressed in [true, false] {
                frame(
                    h,
                    vec![
                        egui::Event::PointerMoved(pos),
                        egui::Event::PointerButton {
                            pos,
                            button: egui::PointerButton::Primary,
                            pressed,
                            modifiers: Default::default(),
                        },
                    ],
                );
            }
            let popup = frame(h, vec![]);
            assert!(label(&popup, "Join or create a network").is_some());
        }
    }

    #[test]
    fn plugin_devices_view_opens_for_the_selected_network() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let ctx = egui::Context::default();
        ctx.set_fonts(app_fonts());
        let agent = AgentClient::spawn(runtime.handle(), ctx.clone());
        let report = tsunagi::ipc::StatusReport {
            networks: vec![tsunagi::ipc::NetworkReport {
                network_id: "test-id".into(),
                name: "lab".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut state = UiState::default();
        state.open_devices.insert("test-id".into());
        let mut deck = tsunagi_ui::deck::Deck::default();
        let traffic = Traffic::default();
        let mut vpn = tsunagi_ui::vpn::Panel {
            client: &agent,
            state: &mut state,
            report: &report,
            traffic: &traffic,
            snapshot: &Default::default(),
            platform: &mut |_| {},
            offer_exit: true,
        };
        let _ = ctx.run(Default::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| deck.home(ui, &mut [&mut vpn]));
        });
        let (plugin, screen) = deck.active().unwrap();
        assert_eq!(
            (plugin, screen.kind, screen.resource.as_str()),
            ("vpn", "devices", "test-id")
        );
        assert!(screen.title.contains("lab"));
    }
    #[test]
    fn route_icons_have_an_embedded_font_in_the_app() {
        let fonts = app_fonts();
        assert!(fonts.font_data.contains_key("phosphor"));
        assert!(
            fonts
                .families
                .get(&egui::FontFamily::Proportional)
                .is_some_and(|family| family.iter().any(|name| name == "phosphor"))
        );
    }
}
