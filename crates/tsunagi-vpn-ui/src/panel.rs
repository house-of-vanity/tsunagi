//! VPN's contributions to the shell.
use crate::{client::Client, devices, home, stats::Traffic};
use tsunagi::ipc::StatusReport;
use tsunagi_ui_kit::deck::{PluginUi, Screen, Tiles};

/// Commands and display name advertised to the host.
pub const MANIFEST: tsunagi_ui_kit::deck::Manifest = tsunagi_ui_kit::deck::Manifest {
    id: "vpn",
    name: "VPN",
    description: "Connect devices on private IP networks and share exit nodes.",
    tools: &[
        tsunagi_ui_kit::deck::Tool {
            icon: egui_phosphor::regular::PULSE,
            title: "Traffic monitor",
            screen: "monitor",
            size: [920., 580.],
        },
        tsunagi_ui_kit::deck::Tool {
            icon: egui_phosphor::regular::PLUS,
            title: "Join or create a network",
            screen: "join",
            size: [340., 238.],
        },
    ],
};
/// Platform integrations used by the VPN screens.
pub enum PlatformAction<'a> {
    /// Render the traffic stream owned by this host.
    Monitor(&'a egui::Context),
    /// Request the Android sensitive clipboard.
    PasteSecret,
}
/// Live VPN view for this frame.
pub struct Panel<'a> {
    /// Local agent command sink.
    pub client: &'a dyn Client,
    /// Persistent VPN view state.
    pub state: &'a mut home::UiState,
    /// Network and device snapshot.
    pub report: &'a StatusReport,
    /// Current flow measurements.
    pub traffic: &'a Traffic,
    /// Full agent snapshot for versioned VIP editing.
    pub snapshot: &'a crate::client::Snapshot,
    /// Host callback for platform-only operations.
    pub platform: &'a mut dyn FnMut(PlatformAction<'_>),
    /// Allow offering a system exit on this platform.
    pub offer_exit: bool,
}
impl PluginUi for Panel<'_> {
    fn id(&self) -> &'static str {
        MANIFEST.id
    }
    fn home(&mut self, tiles: &mut Tiles<'_>) {
        self.state
            .vip_windows
            .retain(|id, _| self.report.networks.iter().any(|n| &n.network_id == id));
        if !self.offer_exit && tiles.landscape() && !self.report.networks.is_empty() {
            tiles.tile("networks", |ui| {
                let width = (ui.available_width() / 3.)
                    .clamp(146., 300.)
                    .min(ui.available_width() * 0.45);
                egui::SidePanel::left("network selector")
                    .resizable(false)
                    .exact_width(width)
                    .show_inside(ui, |ui| {
                        ui.strong("VPN");
                        ui.separator();
                        egui::ScrollArea::vertical()
                            .id_salt("network list")
                            .show(ui, |ui| {
                                for network in &self.report.networks {
                                    home::draw_network_selector(
                                        ui,
                                        network,
                                        self.report,
                                        self.state,
                                        self.traffic,
                                    );
                                }
                            });
                    });
                egui::CentralPanel::default().show_inside(ui, |ui| {
                    let selected =
                        self.report.networks.iter().find(|n| {
                            self.state.selected_network.as_deref() == Some(&n.network_id)
                        });
                    egui::ScrollArea::vertical()
                        .id_salt(("network settings", selected.map(|n| &n.network_id)))
                        .show(ui, |ui| {
                            if let Some(n) = selected {
                                ui.heading(&n.name);
                                ui.push_id(&n.network_id, |ui| {
                                    home::draw_network_details(
                                        ui,
                                        self.client,
                                        self.state,
                                        self.traffic,
                                        n,
                                        self.report,
                                        false,
                                    );
                                });
                            } else {
                                ui.heading("This device");
                                ui.label("Tsunagi Agent is running");
                                home::draw_header(ui, self.client, self.state, self.report);
                            }
                            ui.add_space(80.);
                        });
                });
            });
            if let Some(id) = self.state.open_devices.pop_first()
                && let Some(net) = self.report.networks.iter().find(|n| n.network_id == id)
            {
                tiles.open(Screen::new(
                    "devices",
                    id,
                    devices::title(net),
                    [1180., 480.],
                ));
            }
            self.vip_routes(tiles);
            return;
        }
        if self.report.networks.is_empty() {
            tiles.tile("overview", |ui| {
                ui.strong("VPN");
                ui.weak("No networks yet");
            });
        }
        for network in &self.report.networks {
            tiles.tile(&network.network_id, |ui| {
                home::network_contents(
                    ui,
                    self.client,
                    self.state,
                    self.traffic,
                    network,
                    self.report,
                    self.offer_exit,
                );
            });
            if self.state.open_devices.remove(&network.network_id) {
                let rows = devices::known_count(network, &self.report.endpoint_id);
                tiles.open(Screen::new(
                    "devices",
                    &network.network_id,
                    devices::title(network),
                    [1180., (120. + rows as f32 * 33.).clamp(260., 780.)],
                ));
            }
        }
        self.vip_routes(tiles);
    }
    fn can_close(&mut self, screen: &Screen) -> bool {
        if screen.kind == "vip" {
            if let Some(editor) = self.state.vip_windows.get_mut(&screen.resource)
                && editor.dirty()
            {
                editor.request_close();
                return false;
            }
            self.state.vip_windows.remove(&screen.resource);
        }
        true
    }
    fn screen(&mut self, ctx: &egui::Context, screen: &Screen) -> bool {
        if screen.kind == "monitor" {
            (self.platform)(PlatformAction::Monitor(ctx));
            return true;
        }
        if screen.kind == "join" {
            let done = egui::CentralPanel::default()
                .show(ctx, |ui| {
                    let done = home::draw_join(ui, self.client, &mut self.state.join);
                    if ctx.os() == egui::os::OperatingSystem::Android
                        && ui.button("Paste secret").clicked()
                    {
                        (self.platform)(PlatformAction::PasteSecret);
                    }
                    done
                })
                .inner;
            return !done;
        }
        let Some(net) = self
            .report
            .networks
            .iter()
            .find(|n| n.network_id == screen.resource)
        else {
            return false;
        };
        if screen.kind == "vip" {
            let editor = self
                .state
                .vip_windows
                .entry(screen.resource.clone())
                .or_default();
            if crate::vip::show(ctx, self.client, editor, net, self.snapshot) {
                self.state.vip_windows.remove(&screen.resource);
                return false;
            }
            return true;
        }
        if screen.kind != "devices" {
            return false;
        }
        devices::show(
            ctx,
            self.client,
            &mut self.state.unit,
            (&mut self.state.exit_confirm, &mut self.state.forget_confirm),
            net,
            &self.report.endpoint_id,
            self.traffic,
        );
        true
    }
}

impl Panel<'_> {
    fn vip_routes(&self, tiles: &mut Tiles<'_>) {
        for net in &self.report.networks {
            if self.state.vip_windows.contains_key(&net.network_id)
                && !tiles.is_open("vip", &net.network_id)
            {
                tiles.open(Screen::new(
                    "vip",
                    &net.network_id,
                    format!("VIP · {}", net.name),
                    [1280., 860.],
                ));
            }
        }
    }
}
