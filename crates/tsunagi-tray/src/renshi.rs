//! The persistent tray owns one bundle. Its disposable egui child exchanges
//! bounded status and actions over inherited pipes without learning the DB URL.
use std::io::{BufRead, Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use eframe::egui;
use serde::{Deserialize, Serialize};
use tsunagi::identity::{DeviceGroup, GroupAction, ProfileAction};
use tsunagi::ipc::{self, StatusReport};
use tsunagi_renshi::{Bundle, State, Supervisor};
use tsunagi_ui::deck::{PluginUi, Screen, Tiles};

#[cfg(test)]
mod tests;

type Profile = [u8; 32];

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
enum Command {
    Start,
    Stop,
    Open,
}

#[derive(Serialize, Deserialize, Clone, Copy)]
struct Request {
    profile: Profile,
    command: Command,
}
impl Request {
    fn for_profile(self, profile: Profile) -> Option<Command> {
        (self.profile == profile).then_some(self.command)
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
struct Status {
    profile: Profile,
    state: State,
    progress: Option<Progress>,
}

// An explicit launcher gesture is valid for just the initial profile.
enum LaunchOpen {
    Pending,
    Waiting(Profile),
    Done,
}

impl LaunchOpen {
    fn update(&mut self, status: &Status) -> Option<Request> {
        let profile = status.profile;
        match std::mem::replace(self, Self::Done) {
            Self::Done => return None,
            Self::Waiting(owner) if owner != profile => return None,
            _ => {}
        }
        if status.state == State::Starting {
            *self = Self::Waiting(profile);
        }
        (status.state == State::Ready).then_some(Request {
            profile,
            command: Command::Open,
        })
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
struct Progress {
    model: String,
    percent: u8,
    bytes_per_second: u64,
}

fn progress(root: &Path, profile: Profile) -> Option<Progress> {
    let path = root.join(hex::encode(profile)).join("models-progress.json");
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(4097)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > 4096 {
        return None;
    }
    let p: Progress = serde_json::from_slice(&bytes).ok()?;
    (p.percent <= 100
        && !p.model.is_empty()
        && p.model.len() <= 128
        && !p.model.chars().any(char::is_control))
    .then_some(p)
}

enum Message {
    Request(Request),
    Quit(mpsc::SyncSender<()>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Network {
    Active(Profile),
    Failed(Profile),
}

#[derive(Clone)]
pub(crate) struct Client {
    reference: Arc<str>,
    tx: mpsc::SyncSender<Message>,
    latest: Arc<Mutex<Option<Status>>>,
}

fn installed() -> Option<Bundle> {
    if !cfg!(windows) {
        return None;
    }
    let exe = std::env::current_exe().ok()?;
    Bundle::load(exe.parent()?.join("renshi")).ok()
}

impl Client {
    fn channel(bundle: &Bundle) -> (Self, mpsc::Receiver<Message>) {
        let (tx, rx) = mpsc::sync_channel(8);
        (
            Self {
                reference: Arc::from(bundle.reference.as_str()),
                tx,
                latest: Arc::default(),
            },
            rx,
        )
    }

    pub(crate) fn tray() -> Option<Self> {
        let bundle = installed()?;
        let root = directories::BaseDirs::new()?
            .data_local_dir()
            .join("tsunagi/renshi");
        let (client, rx) = Self::channel(&bundle);
        let latest = client.latest.clone();
        std::thread::Builder::new()
            .name("renshi".into())
            .spawn(move || {
                let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                else {
                    return;
                };
                let Ok(mut supervisor) = Supervisor::new(bundle, root.clone()) else {
                    return;
                };
                let mut network = None;
                let mut request = None;
                let mut launch = if std::env::args_os().any(|arg| arg == "--open-immich") {
                    LaunchOpen::Pending
                } else {
                    LaunchOpen::Done
                };
                loop {
                    let status = runtime.block_on(reconcile(
                        &mut supervisor,
                        &root,
                        &mut network,
                        request.take(),
                    ));
                    if let Some(current) = &status {
                        request = launch.update(current);
                    } else {
                        supervisor.stop();
                    }
                    *latest.lock().unwrap_or_else(|e| e.into_inner()) = status;
                    if request.is_some() {
                        continue;
                    }
                    match rx.recv_timeout(Duration::from_secs(1)) {
                        Ok(Message::Request(r)) => {
                            launch = LaunchOpen::Done;
                            request = Some(r);
                        }
                        Ok(Message::Quit(done)) => {
                            supervisor.stop();
                            let _ = done.try_send(());
                            break;
                        }
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                    }
                }
            })
            .ok()?;
        Some(client)
    }

    pub(crate) fn window(ctx: &egui::Context) -> Option<Self> {
        if !std::env::args_os().any(|arg| arg == crate::TRAY_WINDOW_ARG) {
            return Self::tray();
        }
        let (client, rx) = Self::channel(&installed()?);
        let latest = client.latest.clone();
        let ctx = ctx.clone();
        std::thread::Builder::new()
            .name("renshi-window".into())
            .spawn(move || {
                let mut input = std::io::stdin().lock();
                loop {
                    let mut line = String::new();
                    if writeln!(std::io::stdout(), "renshi-status").is_err()
                        || std::io::stdout().flush().is_err()
                        || (&mut input).take(1024).read_line(&mut line).is_err()
                        || !line.ends_with('\n')
                    {
                        break;
                    }
                    let Ok(status) = serde_json::from_str::<Option<Status>>(&line) else {
                        break;
                    };
                    {
                        let mut old = latest.lock().unwrap_or_else(|e| e.into_inner());
                        if *old != status {
                            *old = status;
                            ctx.request_repaint();
                        }
                    }
                    match rx.recv_timeout(Duration::from_secs(1)) {
                        Ok(Message::Request(r)) => {
                            if let Ok(value) = serde_json::to_string(&r)
                                && writeln!(std::io::stdout(), "renshi {value}").is_err()
                            {
                                break;
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                        _ => break,
                    }
                }
                *latest.lock().unwrap_or_else(|e| e.into_inner()) = None;
                ctx.request_repaint();
            })
            .ok()?;
        Some(client)
    }

    pub(crate) fn handle(&self, line: &str, pipe: &mut impl Write) -> std::io::Result<()> {
        if line == "renshi-status" {
            let mut line = serde_json::to_vec(&self.status())?;
            line.push(b'\n');
            pipe.write_all(&line)?;
        } else if let Some(data) = line.strip_prefix("renshi ")
            && let Ok(request) = serde_json::from_str(data)
        {
            let _ = self.tx.try_send(Message::Request(request));
        }
        Ok(())
    }

    fn status(&self) -> Option<Status> {
        self.latest
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(crate) fn ready(&self) -> bool {
        self.status().is_some_and(|s| s.state == State::Ready)
    }

    pub(crate) fn open(&self) {
        if let Some(Status {
            profile,
            state: State::Ready,
            ..
        }) = self.status()
        {
            self.send(profile, Command::Open);
        }
    }

    fn send(&self, profile: Profile, command: Command) {
        let _ = self
            .tx
            .try_send(Message::Request(Request { profile, command }));
    }

    pub(crate) fn shutdown(&self) {
        let (done, rx) = mpsc::sync_channel(1);
        if self.tx.try_send(Message::Quit(done)).is_ok() {
            let _ = rx.recv_timeout(Duration::from_secs(4));
        }
    }
}

fn network_name(group: &DeviceGroup, status: &StatusReport, seed: u16) -> Option<String> {
    if !group.plugins.vpn || !status.networks.is_empty() {
        return None;
    }
    let taken: std::collections::HashSet<_> =
        group.networks.iter().map(|(_, n)| n.as_str()).collect();
    (0..=u16::MAX)
        .map(|offset| format!("renshi-{:04x}", seed.wrapping_add(offset)))
        .find(|name| !taken.contains(name.as_str()))
}

// Resolve the active profile and authorization afresh, including on Open. Never
// accept a browser target, command line, or profile directory from a window.
async fn reconcile(
    supervisor: &mut Supervisor,
    root: &Path,
    network: &mut Option<Network>,
    request: Option<Request>,
) -> Option<Status> {
    let socket = crate::agent::resolve_socket();
    let (profiles, group) = tokio::try_join!(
        ipc::profiles(&socket, ProfileAction::List),
        ipc::device_group(&socket, GroupAction::List)
    )
    .ok()?;
    let profile = *profiles.active.as_bytes();
    let status = |state| {
        Some(Status {
            profile,
            state,
            progress: if matches!(state, State::Starting | State::NeedsSetup | State::Ready) {
                progress(root, profile)
            } else {
                None
            },
        })
    };
    let pause = root.join(format!("{}.paused", hex::encode(profile)));
    let command = request.and_then(|r| r.for_profile(profile));
    match command {
        Some(Command::Stop) => {
            supervisor.stop();
            if std::fs::write(&pause, []).is_err() {
                return status(State::Failed);
            }
        }
        Some(Command::Start) => {
            supervisor.stop();
            if pause.exists() && std::fs::remove_file(&pause).is_err() {
                return status(State::Failed);
            }
            *network = None;
        }
        _ => {}
    }
    if pause.exists() || !group.plugins.vpn {
        supervisor.stop();
        return status(if pause.exists() {
            State::Stopped
        } else {
            State::RequiresVpn
        });
    }
    if *network == Some(Network::Failed(profile)) {
        return status(State::NetworkError);
    }
    let (state, url) = supervisor
        .poll(profile, command == Some(Command::Open))
        .await;
    if matches!(state, State::Failed | State::DatabaseRequired) {
        return status(state);
    }
    if *network != Some(Network::Active(profile)) {
        let report = ipc::request_status(&socket).await.ok()?;
        if let Some(name) = network_name(&group, &report, rand::random()) {
            if ipc::profiles(&socket, ProfileAction::List)
                .await
                .ok()?
                .active
                != profiles.active
            {
                return None;
            }
            let secret = tsunagi::NetworkSecret::generate().encode();
            if ipc::join_network(&socket, &name, &secret).await.is_err() {
                supervisor.stop();
                *network = Some(Network::Failed(profile));
                return status(State::NetworkError);
            }
        }
        *network = Some(Network::Active(profile));
    }
    if let (Some(Command::Open), Some(url)) = (command, url) {
        if ipc::profiles(&socket, ProfileAction::List)
            .await
            .ok()?
            .active
            != profiles.active
        {
            return None;
        }
        let _ = webbrowser::open(&url);
    }
    status(state)
}

pub(crate) struct Panel<'a> {
    pub client: &'a Client,
    pub agent: &'a crate::agent::AgentClient,
    pub snapshot: &'a crate::agent::Snapshot,
}

fn summary(ui: &mut egui::Ui, state: State, reference: &str) {
    use egui::Color32;
    let (label, color) = match state {
        State::Ready => ("Running", Color32::from_rgb(89, 190, 143)),
        State::Stopped | State::Failed => ("Stopped", ui.visuals().weak_text_color()),
        State::Waiting | State::Starting => ("Starting", ui.visuals().hyperlink_color),
        _ => ("Setup required", Color32::from_rgb(225, 170, 72)),
    };
    let title = ui.strong("Renshi");
    let (mark, dot) = ui.allocate_exact_size(egui::Vec2::splat(10.), egui::Sense::hover());
    if matches!(state, State::Waiting | State::Starting) {
        egui::Spinner::new().size(10.).paint_at(ui, mark);
    } else {
        ui.painter().circle_filled(mark.center(), 3.4, color);
    }
    let text = ui.label(
        egui::RichText::new(label)
            .small()
            .color(ui.visuals().text_color()),
    );
    title.union(dot).union(text).on_hover_ui(|ui| {
        ui.set_max_width(260.);
        ui.strong(format!("Renshi · Immich {reference}"));
        ui.label(match state {
            State::Ready => "Your library is available on this computer.",
            State::Stopped => "Choose Start to run the library for this profile.",
            State::Waiting => "Waiting for the local Tsunagi agent.",
            State::Starting => "Starting the library and checking the local API.",
            State::RequiresVpn => "Enable VPN in Plugins to start the library.",
            State::NetworkError => "Could not create the photo network. Check VPN and retry.",
            State::DatabaseRequired => {
                "Set RENSHI_DB_URL to a dedicated PostgreSQL database and restart the tray."
            }
            State::NeedsSetup => "Waiting for a library account for this Tsunagi profile.",
            State::Failed => {
                "Immich stopped unexpectedly. Check the bundle and database connection, then retry."
            }
        });
    });
}

impl PluginUi for Panel<'_> {
    fn id(&self) -> &'static str {
        "renshi"
    }
    fn screen(&mut self, _: &egui::Context, _: &Screen) -> bool {
        false
    }

    fn home(&mut self, tiles: &mut Tiles<'_>) {
        let Some(Ok(profiles)) = &self.snapshot.profiles else {
            return;
        };
        let profile = *profiles.active.as_bytes();
        let current = self.client.status().filter(|s| s.profile == profile);
        let state = current.as_ref().map_or(State::Waiting, |s| s.state);
        tiles.tile("library", |ui| {
            ui.horizontal_wrapped(|ui| {
                summary(ui, state, self.client.reference.as_ref());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let action = match state {
                        State::Ready => Some(("Open Immich", Command::Open)),
                        State::Stopped => Some(("Start", Command::Start)),
                        State::NetworkError | State::Failed => Some(("Retry", Command::Start)),
                        _ => None,
                    };
                    if let Some((label, command)) = action
                        && ui.small_button(label).clicked()
                    {
                        self.client.send(profile, command);
                    }
                    if matches!(state, State::Ready | State::Starting | State::NeedsSetup)
                        && ui.small_button("Stop").clicked()
                    {
                        self.client.send(profile, Command::Stop);
                    }
                    if let Some(Ok(group)) = &self.snapshot.group {
                        ui.add_enabled_ui(!self.snapshot.busy, |ui| {
                            ui.menu_button("Pair device", |ui| {
                                ui.set_width(
                                    (ui.ctx().screen_rect().width() - 24.).clamp(160., 280.),
                                );
                                let id = ui.make_persistent_id("renshi-pair");
                                let mut menu = ui
                                    .data_mut(|d| d.get_temp::<tsunagi_ui::pairing::GroupMenu>(id))
                                    .unwrap_or_default();
                                if let Some(action) = menu.contents(ui, group) {
                                    self.agent.change_group(action);
                                }
                                ui.data_mut(|d| d.insert_temp(id, menu));
                            });
                        });
                    }
                });
            });
            if let Some(p) = current.and_then(|s| s.progress) {
                let speed = p.bytes_per_second as f64 / 1_048_576.;
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(format!(
                            "{}% · {speed:.1} MiB/s · {}",
                            p.percent, p.model
                        ))
                        .small(),
                    )
                    .truncate(),
                );
            }
        });
    }
}
