//! Android supplies navigation and the VPN lifecycle to the shared egui forms.
use crate::service::{Outcome, Response, State};
use egui::{Color32, Context};
use egui_phosphor::regular as icon;
use std::cell::RefCell;
use tsunagi_ui::{
    about,
    client::{Client, Command, Snapshot, VipSaveResult},
    devices,
    home::{self, UiState},
    stats::{Traffic, Unit},
    vip,
};
use zeroize::{Zeroize, Zeroizing};

const BAD: Color32 = Color32::from_rgb(0xd0, 0x4a, 0x3c);

#[derive(Default, PartialEq, Eq)]
enum Page {
    #[default]
    Home,
    About,
    Pairing,
    Join,
    Devices(String),
    Vips(String),
    Exits,
    Leave(String),
}

#[cfg(test)]
#[test]
fn addon_pairing_waits_for_the_host_and_never_joins_silently() {
    let mut phone = Phone::default();
    phone.installed_packages(5);
    phone.request_pairing("not-a-code".into());
    let ctx = egui::Context::default();
    let render = |phone: &mut Phone, state: &State| {
        let _ = ctx.run(Default::default(), |ctx| {
            phone.draw(ctx, state, |_| unreachable!());
        });
    };
    render(&mut phone, &State::Starting);
    assert!(phone.pair_requested.is_some());
    render(
        &mut phone,
        &State::Ready(Default::default(), std::time::Instant::now()),
    );
    assert!(phone.page == Page::Pairing);
    assert!(phone.pair_requested.is_none());
    assert!(phone.group_action.is_none());
}
#[cfg(test)]
#[test]
fn enabling_an_installed_vpn_requests_consent_before_contacting_the_agent() {
    use tsunagi::identity::{GroupAction, Plugin};
    let mut phone = Phone::default();
    phone.installed_packages(7 | 8);
    phone.group_action = Some(GroupAction::SetPlugin(Plugin::Vpn, true));
    assert!(phone.vpn_consent() == Some(SystemAction::AllowVpn));
    assert!(phone.group_action.is_none());
    for (mask, plugin, enabled) in [
        (7, Plugin::Vpn, true),
        (7 | 8, Plugin::Vpn, false),
        (7 | 8, Plugin::Airs, true),
    ] {
        phone.installed_packages(mask);
        phone.group_action = Some(GroupAction::SetPlugin(plugin, enabled));
        assert!(phone.vpn_consent().is_none());
        assert!(phone.group_action.is_some());
    }
}

impl Page {
    fn network(&self) -> Option<&str> {
        match self {
            Self::Devices(id) | Self::Vips(id) | Self::Leave(id) => Some(id),
            _ => None,
        }
    }
    fn title(&self) -> &'static str {
        match self {
            Self::Home => "tsunagi",
            Self::About => "About",
            Self::Pairing => "My devices",
            Self::Join => "Join a network",
            Self::Devices(_) => "Devices",
            Self::Vips(_) => "VIP",
            Self::Exits => "Exit nodes",
            Self::Leave(_) => "Leave network",
        }
    }
}

/// Operations that require the Android activity.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SystemAction {
    /// Request VPN consent and start the foreground service.
    Start,
    /// Ask Android for VPN access and apply the user's explicit enable request.
    AllowVpn,
    /// Stop the service while preserving this identity and its networks.
    Stop,
    /// Restart the native agent in the running Android service.
    Restart,
    /// Read the clipboard after a user gesture.
    PasteSecret,
    /// Request the Android QR scanner.
    ScanPair,
    /// Paste a pairing code using the Android clipboard.
    PastePair,
    /// Open the separately installed Airs screen.
    OpenAirs,
    /// Open the signed Renshi application.
    OpenRenshi,
    /// Return to the previous Android activity.
    Finish,
}

struct Actions {
    command: RefCell<Option<Command>>,
    busy: bool,
}
impl Client for Actions {
    fn send(&self, cmd: Command) {
        if !self.busy() {
            self.command.replace(Some(cmd));
        }
    }
    fn busy(&self) -> bool {
        self.busy || self.command.borrow().is_some()
    }
}

struct Pending {
    result: Response,
    vip: Option<String>,
    go_home: bool,
}

/// Presentation state of the single Android viewport.
#[derive(Default)]
pub struct Phone {
    page: Page,
    installed: crate::plugins::Installed,
    monitor: Option<crate::monitor::Monitor>,
    cache_dir: Option<std::path::PathBuf>,
    forms: UiState,
    traffic: Traffic,
    snapshot: Snapshot,
    pending: Option<Pending>,
    error: Option<String>,
    clipboard: Option<Zeroizing<String>>,
    landscape: bool,
    pick_exit: bool,
    before_picker: Option<Page>,
    pairing: tsunagi_ui::pairing::GroupMenu,
    pair_requested: Option<Zeroizing<String>>,
    group_pending: Option<Response>,
    group_action: Option<tsunagi::identity::GroupAction>,
    group_checked: Option<std::time::Instant>,
    deck: tsunagi_ui::deck::Deck,
    extensions: tsunagi_ui::Extensions,
    notices: tsunagi_ui::notifications::Notifications,
}

/// Keep reads at tray density. Extra hit area is reserved for the navigation bar.
pub fn configure(ctx: &Context) {
    ctx.set_os(egui::os::OperatingSystem::Android);
    ctx.set_fonts(tsunagi_ui::app_fonts());
    ctx.style_mut(|style| {
        style.spacing.interact_size.y = 19.0;
        style.spacing.button_padding = egui::vec2(6.0, 3.0);
        style.spacing.item_spacing = egui::vec2(6.0, 3.0);
    });
}

impl Phone {
    /// Reconcile the signed packages visible to the host on resume.
    pub fn installed_packages(&mut self, mask: i32) {
        let installed = crate::plugins::Installed::from_mask(mask);
        if self.installed != installed {
            if self.installed.vpn && (!installed.vpn || installed.needs_consent) {
                self.deck = Default::default();
                self.forms = Default::default();
                self.pick_exit = false;
                self.before_picker = None;
                self.home();
            }
            self.installed = installed;
        }
        self.extensions
            .set_available(installed.packages(), Some(installed.renshi));
    }

    /// Accept text returned by the camera or clipboard only on the pairing page.
    pub fn pairing_input(&mut self, text: &str) {
        if self.page == Page::Pairing {
            self.pairing.pairing.receive(text);
        }
    }

    /// A signed companion can prefill the ordinary form. Confirmation stays here.
    pub fn request_pairing(&mut self, text: String) {
        self.pair_requested = Some(Zeroizing::new(text));
    }
    /// Refresh pending requests while the agent is running, on every screen.
    pub fn poll_group(
        &mut self,
        submit: impl FnOnce(crate::service::Request) -> Result<Response, String>,
    ) {
        if let Some(rx) = &mut self.group_pending {
            match rx.try_recv() {
                Ok(Ok(Outcome::Group(g))) => self.snapshot.group = Some(Ok(g.into())),
                Ok(Err(e)) => {
                    self.snapshot.group = Some(Err(e.clone()));
                    self.error = Some(e);
                }
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => return,
                _ => self.error = Some("Agent stopped".into()),
            }
            self.group_pending = None;
        }
        let action = if let Some(action) = self.group_action.take() {
            self.error = None;
            action
        } else if self
            .group_checked
            .is_none_or(|t| t.elapsed() >= std::time::Duration::from_secs(1))
        {
            tsunagi::identity::GroupAction::List
        } else {
            return;
        };
        self.group_checked = Some(std::time::Instant::now());
        match submit(crate::service::Request::Group(action)) {
            Ok(rx) => self.group_pending = Some(rx),
            Err(e) => self.error = Some(e),
        }
    }
    /// Private directory available to a window's temporary SQLite database.
    pub fn set_cache_dir(&mut self, path: std::path::PathBuf) {
        self.cache_dir = Some(path);
    }
    /// Release the agent subscription immediately when the activity goes into the background.
    pub fn pause_monitor(&mut self) {
        if let Some(m) = &mut self.monitor {
            m.pause();
        }
    }
    /// Poll the service only while a traffic screen is visible.
    pub fn poll_monitor(&mut self, open: impl FnOnce() -> Result<Response, String>) {
        if let Some(m) = &mut self.monitor {
            m.poll(open);
        }
    }
    fn home(&mut self) {
        self.monitor = None;

        if let Some(previous) = self.before_picker.take() {
            self.forms.exit_confirm = None;
            self.page = previous;
            return;
        }
        if let Page::Vips(id) = &self.page {
            self.forms.vip_windows.remove(id);
        }
        self.forms.join = Default::default();
        self.forms.exit_confirm = None;
        self.forms.forget_confirm = None;
        self.page = Page::Home;
    }

    /// System Back and toolbar Back use the same draft and confirmation state.
    pub fn back(&mut self) -> Option<SystemAction> {
        if let Some(("vpn", screen)) = self.deck.active()
            && screen.kind == "vip"
        {
            if let Some(editor) = self.forms.vip_windows.get_mut(&screen.resource)
                && editor.dirty()
            {
                editor.request_close();
                return None;
            }
            self.forms.vip_windows.remove(&screen.resource);
        }
        if self.deck.back() {
            return None;
        }
        if self.pending.is_some() {
            return None;
        }
        if self.forms.exit_confirm.take().is_some() || self.forms.forget_confirm.take().is_some() {
            return None;
        }
        if let Page::Vips(id) = &self.page
            && let Some(editor) = self.forms.vip_windows.get_mut(id)
            && editor.dirty()
        {
            editor.request_close();
        } else if self.page == Page::Home && self.landscape && self.forms.close_selection() {
            return None;
        } else if self.page == Page::Home {
            return Some(SystemAction::Finish);
        } else {
            self.home();
        }
        None
    }
    /// Accept a user-initiated paste into the join form.
    pub fn paste_secret(&mut self, value: String) {
        if self.page == Page::Join || self.deck.contains("vpn", "join") {
            self.forms.join.secret.zeroize();
            self.forms.join.secret = Zeroizing::new(value);
        }
    }
    /// Request password input with IME suggestions disabled.
    pub fn secret_focused(&self, ctx: &Context) -> bool {
        ctx.memory(|m| m.has_focus("join-secret".into()) || m.has_focus("endpoint-api-key".into()))
    }
    /// Present an error from an Android operation.
    pub fn error(&mut self, message: String) {
        self.error = Some(message);
    }

    /// The first tile tap opens the chooser once the agent is ready.
    pub fn request_exit_picker(&mut self) {
        self.pick_exit = true;
    }

    fn open_exit_picker(&mut self) {
        if self.page != Page::Exits {
            self.before_picker = Some(std::mem::replace(&mut self.page, Page::Exits));
            self.forms.exit_confirm = None;
        }
    }

    /// This control lives outside both portrait and landscape scroll areas.
    fn exit_button(&mut self, ctx: &Context, ready: bool) {
        let clicked = egui::Area::new("home exit button".into())
            .anchor(egui::Align2::RIGHT_BOTTOM, [-16., -16.])
            .order(egui::Order::Middle)
            .movable(false)
            .show(ctx, |ui| {
                let (rect, response) = ui.allocate_exact_size(
                    egui::vec2(60., 60.),
                    if ready {
                        egui::Sense::click()
                    } else {
                        egui::Sense::hover()
                    },
                );
                let (mut fill, mut ink) = devices::exit_action_colors(ui.visuals().dark_mode);
                if !ready {
                    fill = ui.visuals().widgets.inactive.bg_fill;
                    ink = ui.visuals().weak_text_color();
                }
                ui.painter().circle_filled(rect.center(), 30., fill);
                if ready && (response.hovered() || response.has_focus()) {
                    ui.painter().circle_stroke(rect.center(), 27., (1_f32, ink));
                }
                ui.painter().text(
                    rect.center(),
                    egui::Align2::CENTER_CENTER,
                    icon::SIGN_OUT,
                    egui::FontId::proportional(29.),
                    ink,
                );
                response.widget_info(|| {
                    egui::WidgetInfo::labeled(
                        egui::WidgetType::Button,
                        ready,
                        "Choose an exit node",
                    )
                });
                tsunagi_ui::widgets::hint(response, "Choose an exit node").clicked()
            })
            .inner;
        if ready && clicked {
            self.open_exit_picker();
        }
    }

    /// Take a secret once for the platform’s sensitive clipboard.
    pub fn take_copied_secret(&mut self) -> Option<Zeroizing<String>> {
        self.clipboard.take()
    }

    fn acknowledge(&mut self) {
        let Some(pending) = &mut self.pending else {
            return;
        };
        let outcome = match pending.result.try_recv() {
            Err(tokio::sync::oneshot::error::TryRecvError::Empty) => return,
            Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                Err("Tsunagi Agent stopped".to_owned())
            }
            Ok(v) => v,
        };
        if let Some(token) = pending.vip.take() {
            let result = outcome.and_then(|r| match r {
                Outcome::Saved(vips) => Ok(vips),
                _ => Err("Missing VIP save acknowledgement".into()),
            });
            self.snapshot.vip_result = Some(VipSaveResult { token, result });
        } else {
            match outcome {
                Ok(Outcome::Clipboard(text)) => self.clipboard = Some(text),
                Ok(_) if pending.go_home => self.home(),
                Ok(_) => {}
                Err(e) => self.error = Some(e),
            }
        }
        self.pending = None;
    }

    /// Render a tray view in this viewport and send gestures to the service.
    pub fn draw(
        &mut self,
        ctx: &Context,
        state: &State,
        mut submit: impl FnMut(Command) -> Result<Response, String>,
    ) -> Option<SystemAction> {
        self.acknowledge();
        self.landscape = tsunagi_ui::widgets::landscape(ctx);
        let report = if let State::Ready(report, at) = state {
            if let Some(code) = self.pair_requested.take() {
                self.deck = Default::default();
                self.page = Page::Pairing;
                self.pairing.enter_code(&code);
            }
            if self.snapshot.at != Some(*at) {
                self.snapshot.generation = self.snapshot.generation.wrapping_add(1);
                self.snapshot.at = Some(*at);
                self.snapshot.status = Some(Ok(report.clone()));
                self.traffic.observe(report, *at);
            }
            if self
                .page
                .network()
                .is_some_and(|id| !report.networks.iter().any(|n| n.network_id == id))
            {
                self.home();
            }
            if self
                .forms
                .selected_network
                .as_ref()
                .is_some_and(|id| !report.networks.iter().any(|n| &n.network_id == id))
            {
                self.forms.close_selection();
            }
            if self.pick_exit && self.pending.is_none() {
                self.pick_exit = false;
                self.open_exit_picker();
            }
            Some(report)
        } else {
            if self.page.network().is_some()
                || matches!(self.page, Page::Join | Page::Exits | Page::Pairing)
            {
                self.home();
            }
            self.deck = Default::default();
            self.group_pending = None;
            self.group_checked = None;
            self.group_action = None;
            self.snapshot = Snapshot {
                status: match state {
                    State::Off => Some(Err("Agent stopped".into())),
                    State::Error(e) => Some(Err(e.clone())),
                    _ => None,
                },
                ..Default::default()
            };
            self.traffic = Traffic::default();
            None
        };
        let actions = Actions {
            command: RefCell::default(),
            busy: self.pending.is_some(),
        };
        let roster = self
            .snapshot
            .group
            .as_ref()
            .and_then(|r| r.as_ref().ok())
            .cloned();
        let group = roster.as_deref();
        let saved = group.map(|g| g.plugins).unwrap_or_default();
        let plugins = self.installed.effective(saved);
        let installed = self.installed.packages();
        let mut system = None;
        if let Some(action) =
            tsunagi_ui::pairing::approval_banner(ctx, group, self.group_action.is_some())
        {
            self.group_action = Some(action);
        }
        let plugin_screen = self.deck.active().map(|(_, screen)| screen.title.clone());
        egui::TopBottomPanel::top("navigation").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().interact_size.y = 32.0;
                if (self.page != Page::Home || plugin_screen.is_some())
                    && tsunagi_ui::widgets::icon_button(ui, icon::ARROW_LEFT, "Back").clicked()
                {
                    system = self.back();
                }
                ui.heading(
                    plugin_screen
                        .as_deref()
                        .unwrap_or_else(|| self.page.title()),
                );
                if self.page == Page::Home && plugin_screen.is_none() {
                    ui.weak(env!("CARGO_PKG_VERSION"));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if tsunagi_ui::widgets::icon_button(ui, icon::INFO, "About Tsunagi")
                            .clicked()
                        {
                            self.page = Page::About;
                        }
                        if report.is_some() {
                            if tsunagi_ui::widgets::icon_button(ui, icon::DEVICES, "Pair devices")
                                .clicked()
                            {
                                self.page = Page::Pairing;
                            }
                            if plugins.vpn {
                                ui.selectable_value(&mut self.forms.unit, Unit::Bytes, "bytes");
                                ui.selectable_value(&mut self.forms.unit, Unit::Packets, "pkts");
                            }
                        }
                    });
                } else if self.page == Page::About {
                    if matches!(state, State::Off) {
                        if ui.button("Start agent").clicked() {
                            system = Some(SystemAction::Start);
                        }
                    } else {
                        if ui
                            .add_enabled(
                                !matches!(state, State::Starting),
                                egui::Button::new("Restart agent"),
                            )
                            .clicked()
                        {
                            system = Some(SystemAction::Restart);
                        }
                        if ui.button("Stop agent").clicked() {
                            self.home();
                            system = Some(SystemAction::Stop);
                        }
                    }
                }
            });
            if self.page == Page::Home && plugin_screen.is_none() && report.is_some() {
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if let Some(action) = tsunagi_ui::pairing::plugin_menu_for(
                            ui,
                            group,
                            self.group_pending.is_some() || self.group_action.is_some(),
                            installed,
                            |ui| {
                                if let Some(reason) = self.installed.renshi_blocker(saved) {
                                    tsunagi_ui::pairing::missing(ui, "Renshi", reason);
                                } else if ui.button("Open Renshi").clicked() {
                                    system = Some(SystemAction::OpenRenshi);
                                    ui.close_menu();
                                }
                            },
                        ) {
                            self.group_action = Some(action);
                        }
                        self.extensions.toolbar(ui, plugins, &mut self.deck);
                    });
                });
            }
        });
        let selected = self
            .page
            .network()
            .and_then(|id| report?.networks.iter().find(|n| n.network_id == id));
        if !self.deck.contains("vpn", "monitor") {
            self.monitor = None;
        }
        if self.page == Page::Home
            && let Some(report) = report
        {
            if plugin_screen.is_none() {
                egui::TopBottomPanel::top("identity").show(ctx, |ui| {
                    home::draw_header(ui, &actions, &mut self.forms, report)
                });
            }
            let mut open = None;
            let mut vpn = tsunagi_ui::vpn::Panel {
                client: &actions,
                state: &mut self.forms,
                report,
                traffic: &self.traffic,
                snapshot: &self.snapshot,
                platform: &mut |action| match action {
                    tsunagi_ui::vpn::PlatformAction::Monitor(ctx) => {
                        let monitor = self.monitor.get_or_insert_with(|| {
                            crate::monitor::Monitor::new(self.cache_dir.clone())
                        });
                        egui::CentralPanel::default().show(ctx, |ui| {
                            monitor
                                .view
                                .show(ui, Some(report), self.snapshot.generation)
                        });
                    }
                    tsunagi_ui::vpn::PlatformAction::PasteSecret => {
                        system = Some(SystemAction::PasteSecret)
                    }
                },
                offer_exit: false,
            };
            let mut mounted: Vec<&mut dyn tsunagi_ui::deck::PluginUi> = Vec::new();
            if plugins.vpn {
                mounted.push(&mut vpn);
            }
            if plugin_screen.is_some() {
                self.deck.windows(ctx, true, &mut mounted);
            } else {
                egui::CentralPanel::default().show(ctx, |ui| {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                if !installed.vpn {
                                    tsunagi_ui::pairing::missing(
                                        ui,
                                        "VPN",
                                        "Requires the VPN plugin",
                                    );
                                } else if self.installed.needs_consent
                                    && ui.button("Allow VPN").clicked()
                                {
                                    open = Some(SystemAction::AllowVpn);
                                }
                                if plugins.airs && ui.button("Open Airs").clicked() {
                                    open = Some(SystemAction::OpenAirs);
                                }
                                if !installed.airs {
                                    tsunagi_ui::pairing::missing(
                                        ui,
                                        "Airs",
                                        "Requires the Airs plugin",
                                    );
                                }
                                if let Some(reason) = self.installed.renshi_blocker(saved) {
                                    tsunagi_ui::pairing::missing(ui, "Renshi", reason);
                                } else if ui.button("Open Renshi").clicked() {
                                    open = Some(SystemAction::OpenRenshi);
                                }
                            });
                            self.deck.home(ui, &mut mounted);
                            ui.add_space(64.);
                        });
                });
            }
            system = open.or(system);
            if self.deck.active().is_none() && plugins.vpn && self.forms.exit_confirm.is_none() {
                self.exit_button(ctx, !actions.busy());
            }
            devices::confirm_exit(ctx, &actions, &mut self.forms.exit_confirm, None);
        } else {
            match (&self.page, selected) {
                (Page::About, _) => about::show(ctx, None, &self.snapshot, &self.extensions),
                (Page::Pairing, _) => {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        if let Some(g) = group {
                            ui.add_enabled_ui(self.group_action.is_none(), |ui| {
                                if let Some(action) = self.pairing.contents_for(ui, g, installed) {
                                    self.group_action = Some(action);
                                }
                            });
                        } else {
                            ui.spinner();
                        }
                    });
                    tsunagi_ui::pairing::qr_window(ctx, group, None);
                    system = self.pairing.pairing.take_input().map(|r| match r {
                        tsunagi_ui::pairing::Input::Paste => SystemAction::PastePair,
                        tsunagi_ui::pairing::Input::Scan => SystemAction::ScanPair,
                    });
                    ctx.request_repaint_after(std::time::Duration::from_millis(250));
                }
                (Page::Vips(id), Some(network)) => {
                    let editor = self.forms.vip_windows.entry(id.clone()).or_default();
                    if vip::show(ctx, &actions, editor, network, &self.snapshot) {
                        self.home();
                    }
                }
                (Page::Devices(_), Some(network)) => {
                    if let Some(report) = report {
                        devices::show(
                            ctx,
                            &actions,
                            &mut self.forms.unit,
                            (&mut self.forms.exit_confirm, &mut self.forms.forget_confirm),
                            network,
                            &report.endpoint_id,
                            &self.traffic,
                        );
                    }
                }
                _ => {
                    egui::CentralPanel::default().show(ctx, |ui| {
                    egui::ScrollArea::vertical().id_salt(self.page.title()).auto_shrink([false, false]).show(ui, |ui| {
                        let Some(report) = report else {
                            match state {
                                State::Starting => {ui.spinner(); ui.label("Starting Tsunagi Agent…");}
                                _ => {
                                    if let State::Error(e) = state {ui.colored_label(BAD, e);} else {ui.weak("Tsunagi Agent is stopped");}
                                    if ui.button("Start Tsunagi Agent").clicked() {self.error = None; system = Some(SystemAction::Start);}
                                }
                            }
                            return;
                        };
                        match &self.page {
                            Page::Join => {
                                home::draw_join(ui, &actions, &mut self.forms.join);
                                if ui.button(format!("{} Paste secret", icon::CLIPBOARD)).clicked() {system = Some(SystemAction::PasteSecret);}
                            }
                            Page::Exits => {
                                if let Some(choice) = devices::choose_exit_with_tests(ui, &report.networks, &report.endpoint_id, &actions) {
                                    self.forms.exit_confirm = Some(choice);
                                }
                                if report.networks.is_empty() && ui.button("Join or create a network").clicked() {
                                    self.before_picker = None;
                                    self.page = Page::Join;
                                }
                            }
                            Page::Leave(id) => {
                                if let Some(n) = selected {
                                    ui.label(format!("Leave {} on this phone? You will need its secret to join again.", n.name));
                                    if ui.button("Leave network").clicked() {actions.send(Command::Leave {network_id: id.clone()});}
                                    if ui.button("Cancel").clicked() {self.home();}
                                }
                            }
                            _ => {}
                        }
                    });
                });
                    if let Some(report) = report
                        && self.page == Page::Home
                    {
                        for n in &report.networks {
                            if self.forms.open_devices.remove(&n.network_id) {
                                self.page = Page::Devices(n.network_id.clone());
                                break;
                            }
                            if self.forms.vip_windows.contains_key(&n.network_id) {
                                self.page = Page::Vips(n.network_id.clone());
                                break;
                            }
                        }
                    }
                    if self.page == Page::Home && plugins.vpn && self.forms.exit_confirm.is_none() {
                        self.exit_button(ctx, report.is_some() && !actions.busy());
                    }
                    devices::confirm_exit(ctx, &actions, &mut self.forms.exit_confirm, None);
                }
            }
        }
        if let Some(error) = self.error.take() {
            let _ = self.notices.channel().send(Err(error));
        }
        self.notices.show(ctx);
        if let Some(command) = actions.command.into_inner() {
            self.error = None;
            if let Command::Leave { network_id } = &command
                && !matches!(self.page, Page::Leave(_))
            {
                self.page = Page::Leave(network_id.clone());
            } else {
                let token = match &command {
                    Command::SaveVip { token, .. } => Some(token.clone()),
                    _ => None,
                };
                let go_home = matches!(
                    command,
                    Command::Join { .. } | Command::Leave { .. } | Command::SetExitNode { .. }
                );
                match submit(command) {
                    Ok(result) => {
                        self.pending = Some(Pending {
                            result,
                            vip: token,
                            go_home,
                        })
                    }
                    Err(error) => {
                        if let Some(token) = token {
                            self.snapshot.vip_result = Some(VipSaveResult {
                                token,
                                result: Err(error),
                            });
                        } else {
                            self.error = Some(error);
                        }
                    }
                }
            }
        }
        self.vpn_consent().or(system)
    }

    fn vpn_consent(&mut self) -> Option<SystemAction> {
        use tsunagi::identity::{GroupAction, Plugin};
        if self.installed.vpn
            && self.installed.needs_consent
            && matches!(
                self.group_action,
                Some(GroupAction::SetPlugin(Plugin::Vpn, true))
            )
        {
            self.group_action = None;
            return Some(SystemAction::AllowVpn);
        }
        None
    }
}
