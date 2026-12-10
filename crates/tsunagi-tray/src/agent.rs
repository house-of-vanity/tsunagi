//! The client side: a background worker that talks to the agent over the local
//! control socket, off the UI thread.
//!
//! The UI never blocks on IO. A worker on a tokio runtime polls the agent for
//! status on an interval and runs the commands the UI sends (join, leave,
//! activate, broadcast), writing the latest snapshot into shared state and
//! asking egui to repaint. The whole thing is a thin layer over
//! [`tsunagi::ipc`]; no protocol is re-implemented here.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use eframe::egui;
use tokio::sync::mpsc;

use tsunagi::identity::ProfileAction;
use tsunagi::ipc;

use tsunagi_ui::client::Client;
pub(crate) use tsunagi_ui::client::{Command, Snapshot, VipSaveResult};
use tsunagi_ui::notifications::{Notice, Notifications};

impl Client for AgentClient {
    fn ai_peer(&self, ui: &mut egui::Ui, network: &str, peer: &str) {
        self.ai.peer(ui, network, peer);
    }
    fn send(&self, command: Command) {
        self.send(command);
    }
    fn busy(&self) -> bool {
        lock(&self.shared).busy
    }
}

/// Handle the UI holds: send commands, read the latest snapshot.
#[derive(Clone)]
pub(crate) struct AgentClient {
    notices: Arc<Mutex<Notifications>>,
    pub(crate) ai: crate::ai::AiUi,
    tx: mpsc::UnboundedSender<DesktopCommand>,
    shared: Arc<Mutex<Snapshot>>,
    /// A secret fetched for the clipboard, taken by the UI thread which owns
    /// the clipboard; kept out of [`Snapshot`] so it is copied once, not every
    /// frame, and never travels in the cloned snapshot.
    pending_copy: Arc<Mutex<Option<String>>>,
}

enum DesktopCommand {
    Agent(Command),
    Profile(ProfileAction),
    Group(tsunagi::identity::GroupAction),
}

impl AgentClient {
    /// Starts the worker on `runtime`, reporting to `ctx` (for repaints).
    pub(crate) fn spawn(runtime: &tokio::runtime::Handle, ctx: egui::Context) -> Self {
        let notices = Notifications::default();
        let (tx, rx) = mpsc::unbounded_channel();
        let shared = Arc::new(Mutex::new(Snapshot {
            socket: resolve_socket(),
            ..Snapshot::default()
        }));
        let pending_copy = Arc::new(Mutex::new(None));
        runtime.spawn(worker(
            rx,
            Arc::clone(&shared),
            Arc::clone(&pending_copy),
            notices.channel(),
            ctx,
        ));
        Self {
            notices: Arc::new(Mutex::new(notices)),
            ai: crate::ai::AiUi::new(runtime),
            tx,
            shared,
            pending_copy,
        }
    }

    /// Route an action result to the window's notification channel.
    pub(crate) fn notify(&self, notice: Notice) {
        let _ = lock(&self.notices).channel().send(notice);
    }
    pub(crate) fn show_notices(&self, ctx: &egui::Context) {
        lock(&self.notices).show(ctx);
    }

    /// Takes any secret the worker fetched for the clipboard.
    pub(crate) fn take_pending_copy(&self) -> Option<String> {
        lock(&self.pending_copy).take()
    }

    /// The control socket this client talks to, as last resolved.
    pub(crate) fn socket(&self) -> PathBuf {
        lock(&self.shared).socket.clone()
    }

    /// Sends a command; a dropped worker simply means nothing happens.
    pub(crate) fn send(&self, command: Command) {
        self.enqueue(DesktopCommand::Agent(command));
    }

    pub(crate) fn change_profile(&self, action: ProfileAction) {
        self.enqueue(DesktopCommand::Profile(action));
    }
    pub(crate) fn change_group(&self, action: tsunagi::identity::GroupAction) {
        self.enqueue(DesktopCommand::Group(action));
    }

    fn enqueue(&self, command: DesktopCommand) {
        // Disable protocol editing until the refreshed snapshot arrives;
        // otherwise a second checkbox click could replace the first edit
        // using the same stale network selection.
        lock(&self.shared).busy = true;
        if self.tx.send(command).is_err() {
            lock(&self.shared).busy = false;
        }
    }

    /// A copy of the latest snapshot.
    pub(crate) fn snapshot(&self) -> Snapshot {
        lock(&self.shared).clone()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// The worker loop: refresh on an interval and whenever a command runs.
async fn worker(
    mut rx: mpsc::UnboundedReceiver<DesktopCommand>,
    shared: Arc<Mutex<Snapshot>>,
    pending_copy: Arc<Mutex<Option<String>>>,
    notices: tokio::sync::broadcast::Sender<Notice>,
    ctx: egui::Context,
) {
    refresh(&shared, &notices, &ctx).await;
    loop {
        let interval = {
            let snapshot = lock(&shared);
            tsunagi_ui::client::status_poll_interval(
                snapshot
                    .status
                    .as_ref()
                    .and_then(|s| s.as_ref().ok())
                    .map(Arc::as_ref),
            )
        };
        tokio::select! {
            _ = tokio::time::sleep(interval) => {
                refresh(&shared, &notices, &ctx).await;
            }
            command = rx.recv() => {
                let Some(command) = command else { return };
                let socket = resolve_socket();
                match command {
                    DesktopCommand::Agent(command) => run(&socket, command, &shared, &pending_copy, &notices, &ctx).await,
                    DesktopCommand::Profile(action) => {
                        let result = ipc::profiles(&socket, action).await;
                        if let Err(e) = result { let _ = notices.send(Err(e.to_string())); }
                    }
                    DesktopCommand::Group(action)=>{
                        let result=ipc::device_group(&socket,action).await;
                        if let Err(e) = result { let _ = notices.send(Err(e.to_string())); }
                    }
                }
                refresh(&shared, &notices, &ctx).await;
                lock(&shared).busy = false;
                ctx.request_repaint_of(egui::ViewportId::ROOT);
            }
        }
    }
}

/// Reads status and stores it, mapping any failure to a human string.
///
/// The socket is looked for again each time: a window opened before the agent
/// was started would otherwise keep asking the per-user path for ever, while
/// the service came up at the system one.
async fn refresh(
    shared: &Arc<Mutex<Snapshot>>,
    notices: &tokio::sync::broadcast::Sender<Notice>,
    ctx: &egui::Context,
) {
    let socket = resolve_socket();
    let status = ipc::request_status(&socket)
        .await
        .map_err(|err| err.to_string());
    let (profiles, group) = if status.is_ok() {
        let (p, g) = tokio::join!(
            ipc::profiles(&socket, ProfileAction::List),
            ipc::device_group(&socket, tsunagi::identity::GroupAction::List)
        );
        (
            Some(p.map(Arc::new).map_err(|e| e.to_string())),
            Some(g.map(Arc::new).map_err(|e| e.to_string())),
        )
    } else {
        (None, None)
    };
    {
        let mut guard = lock(shared);
        let previous = guard.status.as_ref().and_then(|r| r.as_ref().ok());
        if let Ok(report) = &status {
            if !report.cache_healthy && previous.is_none_or(|old| old.cache_healthy) {
                let _ = notices.send(Err("Device cache unavailable".into()));
            }
            if let Some(error) = &report.overlay_config_error
                && previous.and_then(|old| old.overlay_config_error.as_ref()) != Some(error)
            {
                let _ = notices.send(Err(format!("Shared overlay interface: {error}")));
            }
        } else if let Err(error) = &status
            && guard.status.as_ref().and_then(|r| r.as_ref().err()) != Some(error)
        {
            let _ = notices.send(Err(error.clone()));
        }
        guard.status = Some(status.map(Arc::new));
        guard.profiles = profiles;
        guard.group = group;
        guard.generation = guard.generation.wrapping_add(1);
        guard.at = Some(Instant::now());
        guard.socket = socket;
    }
    ctx.request_repaint_of(egui::ViewportId::ROOT);
}

/// Runs one command and records its outcome.
async fn run(
    socket: &std::path::Path,
    command: Command,
    shared: &Arc<Mutex<Snapshot>>,
    pending_copy: &Arc<Mutex<Option<String>>>,
    notices: &tokio::sync::broadcast::Sender<Notice>,
    ctx: &egui::Context,
) {
    lock(shared).busy = true;
    ctx.request_repaint_of(egui::ViewportId::ROOT);

    let outcome: Result<String, String> = match command {
        Command::SaveVip {
            token,
            network_id,
            config,
            expected,
            delete,
        } => {
            let result = ipc::save_vip(socket, &network_id, config, expected, delete)
                .await
                .map_err(|e| e.to_string());
            lock(shared).vip_result = Some(VipSaveResult {
                token,
                result: result.clone(),
            });
            result.map(|_| "VIP configuration saved".into())
        }
        Command::ForgetNode {
            network_id,
            peer,
            expected_version,
        } => ipc::forget_node(socket, &network_id, &peer, expected_version)
            .await
            .map(|report| {
                format!(
                    "forgot node claim v{}; cleanup queued to {} peers",
                    report.record_version, report.peers_told
                )
            })
            .map_err(|err| err.to_string()),
        Command::SetProtocols {
            network_id,
            protocols,
        } => ipc::set_protocols(socket, &network_id, protocols)
            .await
            .map(|names| {
                format!(
                    "protocols: {}",
                    if names.is_empty() {
                        "none".into()
                    } else {
                        names.join(", ")
                    }
                )
            })
            .map_err(|err| err.to_string()),
        Command::SetActive { network_id, active } => ipc::set_active(socket, &network_id, active)
            .await
            .map(|report| {
                let state = if report.active { "started" } else { "stopped" };
                if report.suspended.is_empty() {
                    format!("{} {}", state, report.name)
                } else {
                    format!(
                        "{} {}; suspended {} until it stops",
                        state,
                        report.name,
                        report
                            .suspended
                            .iter()
                            .map(|n| format!("{} ({})", n.name, n.network_id))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                }
            })
            .map_err(|err| err.to_string()),
        Command::SetBroadcast {
            network_id,
            enabled,
        } => ipc::set_broadcast(socket, &network_id, enabled)
            .await
            .map(|on| format!("broadcast {}", if on { "on" } else { "off" }))
            .map_err(|err| err.to_string()),
        Command::SetExitOffer {
            network_id,
            enabled,
        } => ipc::set_exit_offer(socket, &network_id, enabled)
            .await
            .map(|on| format!("exit node {}", if on { "on" } else { "off" }))
            .map_err(|err| err.to_string()),
        Command::SetExitNode { network_id, peer } => {
            ipc::set_exit_node(socket, &network_id, peer.as_deref())
                .await
                .map(|peer| match peer {
                    Some(_) => "now using the exit node".to_string(),
                    None => "stopped using an exit node".to_string(),
                })
                .map_err(|err| err.to_string())
        }
        Command::StartSpeedTest { network_id, peer } => {
            ipc::start_speed_test(socket, &network_id, peer.as_deref(), false)
                .await
                .map(|_| String::new())
                .map_err(|err| err.to_string())
        }
        Command::StopSpeedTest { network_id } => ipc::stop_speed_test(socket, &network_id)
            .await
            .map(|_| String::new())
            .map_err(|err| err.to_string()),
        Command::Join { name, secret } => ipc::join_network(socket, &name, &secret)
            .await
            .map(|report| {
                format!(
                    "{} {}",
                    if report.active {
                        "joined"
                    } else {
                        "configured; stopped by range conflict:"
                    },
                    report.name
                )
            })
            .map_err(|err| err.to_string()),
        Command::Leave { network_id } => ipc::leave_network(socket, &network_id)
            .await
            .map(|report| format!("left {}", report.name))
            .map_err(|err| err.to_string()),
        Command::SetHostname(name) => ipc::set_hostname(socket, &name)
            .await
            .map(|accepted| format!("hostname: {accepted}"))
            .map_err(|err| err.to_string()),
        Command::CopySecret { network_id } => {
            match ipc::network_secret(socket, &network_id).await {
                // The secret goes only to the clipboard slot, never into the
                // banner text or any log line.
                Ok(secret) => {
                    *lock(pending_copy) = Some(secret);
                    Ok("secret copied to clipboard".to_string())
                }
                Err(err) => Err(err.to_string()),
            }
        }
    };

    if !matches!(&outcome, Ok(message) if message.is_empty()) {
        let _ = notices.send(outcome);
    }
    ctx.request_repaint_of(egui::ViewportId::ROOT);
}

/// Where the GUI looks for the agent: `TSUNAGI_CONTROL_SOCKET` if set, else the
/// platform default (the system service's path).
pub(crate) fn resolve_socket() -> PathBuf {
    if let Some(path) = std::env::var_os("TSUNAGI_CONTROL_SOCKET") {
        return PathBuf::from(path);
    }
    ipc::default_control_socket_path()
}
