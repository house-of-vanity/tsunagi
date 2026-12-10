//! Native network AI controls. Every blocking operation is dispatched off the UI thread.
use crate::webui::{self, Status};
use eframe::egui;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tsunagi_ai::codex_cli::CliKind;
use tsunagi_ai::{Command, EndpointRow, Snapshot};

#[derive(Default)]
struct Editor {
    host: String,
    installs: Vec<(String, tsunagi_ai::codex_cli::CliStatus)>,
    id: Option<String>,
    name: String,
    codex: bool,
    cli: CliKind,
    address: String,
    executable: String,
    picker: codex_picker::Picker,
    key: String,
}
struct WorkerCheck {
    url: String,
    address: Option<String>,
    status: Option<tsunagi_ai::codex_cli::CliStatus>,
}
#[derive(Default)]
struct Network {
    open: bool,
    filter: Option<String>,
    editor: Option<Editor>,
    delete: Option<String>,
    selected: Option<String>,
    manage: bool,
    loaded: Option<String>,
    view: Option<Arc<Snapshot>>,
    // Keep an explicit owner check across periodic catalog refreshes. The URL
    // identifies the peer/endpoint and the address identifies its current worker.
    worker_status: Option<WorkerCheck>,
    busy: bool,
    refresh: Option<Instant>,
    error: Option<String>,
    webui: Status,
    starting: Option<Instant>,
    stopping: bool,
    status_checked: Option<Instant>,
    launch_error: Option<String>,
    testing: Option<(String, String, String)>,
}
#[derive(Clone)]
pub(crate) struct AiUi {
    nets: Arc<Mutex<BTreeMap<String, Network>>>,
    runtime: tokio::runtime::Handle,
}
impl AiUi {
    pub(crate) fn new(runtime: &tokio::runtime::Handle) -> Self {
        Self {
            nets: Default::default(),
            runtime: runtime.clone(),
        }
    }
    fn request(&self, ctx: &egui::Context, id: &str, cmd: Command, expected: Option<String>) {
        let net = id.to_owned();
        let data = self.nets.clone();
        let ctx = ctx.clone();
        self.runtime.spawn(async move {
            let inner = match &cmd {
                Command::OnDevice { command, .. } => command.as_ref(),
                c => c,
            };
            let saving = matches!(inner, Command::Save { .. });
            let scanning = matches!(inner, Command::ScanCodex | Command::ScanClaude);
            let checking = match inner {
                Command::CodexStatus { id } => Some(id.clone()),
                _ => None,
            };
            let result = request(&net, cmd, expected).await;
            let mut nets = data.lock().unwrap_or_else(|e| e.into_inner());
            let state = nets.entry(net).or_default();
            if let Some(id) = checking {
                if let Some(row) = state
                    .view
                    .as_ref()
                    .and_then(|view| view.mine.iter().find(|row| row.id == id))
                {
                    let status = result
                        .ok()
                        .and_then(|v| {
                            v.mine
                                .into_iter()
                                .find(|r| r.id == id && r.address == row.address)
                        })
                        .and_then(|r| r.codex_status);
                    state.worker_status = Some(WorkerCheck {
                        url: row.url.clone(),
                        address: row.address.clone(),
                        status,
                    });
                }
                state.busy = false;
                state.refresh = Some(Instant::now());
                ctx.request_repaint();
                return;
            }
            match result {
                Ok(view) => {
                    if scanning && let Some(edit) = &mut state.editor {
                        edit.installs.clone_from(&view.installations);
                    }
                    state.view = Some(Arc::new(view));
                    if saving {
                        state.editor = None;
                    }
                    state.error = None
                }
                Err(e) => state.error = Some(e),
            }
            state.busy = false;
            state.testing = None;
            state.refresh = Some(Instant::now());
            ctx.request_repaint();
        });
    }
    pub(crate) fn peer(&self, ui: &mut egui::Ui, id: &str, peer: &str) {
        if ui
            .small_button("AI")
            .on_hover_text("AI endpoints from this peer")
            .clicked()
        {
            let mut nets = self.nets.lock().unwrap_or_else(|e| e.into_inner());
            let state = nets.entry(id.into()).or_default();
            state.open = true;
            state.manage = false;
            state.filter = Some(peer.into());
            state.refresh = None;
            state.error = None;
        }
    }
    fn refresh_catalog(&self, ctx: &egui::Context, id: &str, state: &mut Network) {
        if !state.busy
            && state
                .refresh
                .is_none_or(|t| t.elapsed() > Duration::from_secs(3))
        {
            state.busy = true;
            self.request(ctx, id, Command::List, None);
        }
    }
    pub(crate) fn profile_card(&self, ui: &mut egui::Ui, id: &str, owner: &str) {
        if ui
            .button(format!(
                "{} AI chat",
                egui_phosphor::regular::CHAT_CIRCLE_TEXT
            ))
            .clicked()
            && let Err(e) = crate::tray::open_chat()
        {
            ui.colored_label(ui.visuals().error_fg_color, e);
        }
        let mut nets = self.nets.lock().unwrap_or_else(|e| e.into_inner());
        let state = nets.entry(id.into()).or_default();
        if webui::SUPPORTED
            && state
                .status_checked
                .is_none_or(|t| t.elapsed() >= Duration::from_millis(250))
        {
            state.status_checked = Some(Instant::now());
            let observed = if state.stopping {
                Status::Stopping
            } else {
                webui::status(owner, id)
            };
            state.webui = match (observed, state.starting) {
                (Status::Idle | Status::Failed(_), Some(t))
                    if t.elapsed() < Duration::from_secs(2) =>
                {
                    Status::Starting
                }
                (Status::Idle, Some(_)) => {
                    state.launch_error = Some("Open WebUI stopped during startup".into());
                    Status::Failed("Open WebUI stopped during startup".into())
                }
                (Status::Idle, None) if state.launch_error.is_some() => {
                    Status::Failed(state.launch_error.clone().unwrap_or_default())
                }
                (status, _) => status,
            };
            if !matches!(
                state.webui,
                Status::Starting | Status::PreparingRuntime | Status::Restarting
            ) {
                state.starting = None;
            }
        }
        let counts = state.view.as_ref().map(|view| {
            (
                view.mine.len(),
                view.mine.iter().map(|r| r.models.len()).sum(),
            )
        });
        let (browse, action) = launch::row(ui, &state.webui, counts);
        if browse {
            state.manage = true;
            state.open = true;
            state.filter = None;
            if state.error.is_some() {
                state.refresh = None;
                state.error = None;
            }
        }
        if let Some(action) = action {
            state.launch_error = None;
            let result = match action {
                launch::Action::Start => webui::start(owner, id),
                launch::Action::Restart => webui::restart(owner, id),
                launch::Action::Stop => {
                    state.stopping = true;
                    let (owner, id) = (owner.to_owned(), id.to_owned());
                    let nets = Arc::clone(&self.nets);
                    let ctx = ui.ctx().clone();
                    self.runtime.spawn(async move {
                        let result = webui::stop(&owner, &id).await;
                        let mut nets = nets.lock().unwrap_or_else(|e| e.into_inner());
                        let state = nets.entry(id).or_default();
                        state.stopping = false;
                        state.status_checked = None;
                        state.launch_error = result.err();
                        ctx.request_repaint();
                    });
                    Ok(())
                }
            };
            match result {
                Ok(()) => {
                    state.starting = (action != launch::Action::Stop).then(Instant::now);
                    state.webui = match action {
                        launch::Action::Start => Status::Starting,
                        launch::Action::Restart => Status::Restarting,
                        launch::Action::Stop => Status::Stopping,
                    }
                }
                Err(e) => {
                    state.launch_error = Some(e.clone());
                    state.webui = Status::Failed(e);
                }
            }
        }
        if let Some(e) = state.launch_error.as_ref().or(match &state.webui {
            Status::Failed(e) => Some(e),
            _ => None,
        }) {
            ui.colored_label(ui.visuals().error_fg_color, e);
        }
        self.refresh_catalog(ui.ctx(), id, state);
        ui.ctx()
            .request_repaint_after(Duration::from_millis(if state.starting.is_some() {
                250
            } else {
                2000
            }));
    }
    pub(crate) fn windows(&self, ctx: &egui::Context) {
        let ids = self
            .nets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(_, s)| s.open)
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>();
        for id in ids {
            ctx.show_viewport_immediate(
                egui::ViewportId::from_hash_of(("ai", &id)),
                egui::ViewportBuilder::default()
                    .with_title("AI endpoints")
                    .with_app_id(crate::icon::APP_ID)
                    .with_icon(crate::icon::window())
                    .with_inner_size([710., 455.])
                    .with_min_inner_size([350., 300.]),
                |ctx, _| {
                    let mut nets = self.nets.lock().unwrap_or_else(|e| e.into_inner());
                    let state = nets.entry(id.clone()).or_default();
                    if ctx.input(|i| i.viewport().close_requested()) {
                        state.open = false;
                        return;
                    }
                    let command = egui::CentralPanel::default()
                        .show(ctx, |ui| {
                            catalog::show(ui, state, !id.starts_with("profile."))
                        })
                        .inner;
                    if state.manage
                        && let Some(edit) = &mut state.editor
                        && edit.codex
                        && state
                            .view
                            .as_ref()
                            .is_some_and(|v| edit.host.is_empty() || edit.host == v.device)
                    {
                        edit.picker
                            .update(ctx, &mut edit.executable, &self.runtime, edit.cli);
                    }
                    if !state.busy
                        && let Some(cmd) = command
                    {
                        if let Command::Test {
                            peer,
                            endpoint,
                            model,
                        } = &cmd
                        {
                            state.testing = Some((peer.clone(), endpoint.clone(), model.clone()));
                        }
                        state.busy = true;
                        let host = state.editor.as_ref().map(|e| e.host.clone()).or_else(|| {
                            state
                                .view
                                .as_ref()?
                                .mine
                                .iter()
                                .find(|r| Some(&r.url) == state.selected.as_ref())
                                .map(|r| r.peer.clone())
                        });
                        let cmd = if matches!(
                            &cmd,
                            Command::Save { .. }
                                | Command::Delete { .. }
                                | Command::CodexStatus { .. }
                                | Command::Publish { .. }
                                | Command::Share { .. }
                                | Command::ScanClaude
                                | Command::ScanCodex
                        ) && let Some(peer) = host.filter(|h| {
                            !h.is_empty() && state.view.as_ref().is_some_and(|v| h != &v.device)
                        }) {
                            Command::OnDevice {
                                peer,
                                command: Box::new(cmd),
                            }
                        } else {
                            cmd
                        };
                        self.request(
                            ctx,
                            &id,
                            cmd,
                            state.view.as_ref().map(|v| v.profile.clone()),
                        );
                    }
                    if !id.starts_with("profile.") {
                        self.refresh_catalog(ctx, &id, state);
                        ctx.request_repaint_after(Duration::from_secs(3));
                    }
                },
            );
        }
    }
}
mod catalog;
mod codex_picker;
mod codex_search;
mod launch;
pub(crate) async fn request(
    id: &str,
    mut cmd: Command,
    expected: Option<String>,
) -> Result<Snapshot, String> {
    let mut registration = PendingWorker(None);
    if let Command::Save {
        codex: true,
        cli,
        selection,
        address,
        key,
        ..
    } = &mut cmd
        && address.parse::<std::net::SocketAddr>().is_err()
    {
        let executable = codex_search::resolve(address, *cli).await?;
        *selection = Some(executable.display().to_string());
        let (worker, token) = launch_worker(executable, *cli, &mut registration).await?;
        *address = worker;
        *key = Some(token);
    }
    if let Some(expected) = expected {
        cmd = Command::ForProfile {
            expected,
            command: Box::new(cmd),
        };
    }
    let payload = serde_json::to_string(&cmd).map_err(|_| "Cannot encode AI command")?;
    let reply = tsunagi::ipc::ai(&crate::agent::resolve_socket(), id, payload)
        .await
        .map_err(|e| format!("AI management unavailable: {e}"))?;
    let view = serde_json::from_str(&reply).map_err(|_| "Invalid AI management response")?;
    registration.0.take();
    Ok(view)
}

// The registered worker serves the agent after the endpoint window closes.
// Until the agent accepts it, the launching window owns cleanup.
struct PendingWorker(Option<tokio::process::Child>);
impl Drop for PendingWorker {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            let _ = child.start_kill();
        }
    }
}

async fn launch_worker(
    executable: std::path::PathBuf,
    kind: CliKind,
    registration: &mut PendingWorker,
) -> Result<(String, String), String> {
    let tray = std::env::current_exe().map_err(|e| format!("Cannot locate Tsunagi tray: {e}"))?;
    let mut command = std::process::Command::new(tray);
    webui::background(&mut command);
    command
        .arg(match kind {
            CliKind::Codex => "--codex-worker",
            CliKind::Claude => "--claude-worker",
        })
        .arg(executable);
    let mut child = tokio::process::Command::from(command)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .stdin(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("Cannot start Tsunagi CLI worker: {e}"))?;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt};
    let mut line = String::new();
    let out = child
        .stdout
        .take()
        .ok_or("Worker registration pipe unavailable")?;
    registration.0 = Some(child);
    tokio::time::timeout(
        Duration::from_secs(8),
        tokio::io::BufReader::new(out.take(1024)).read_line(&mut line),
    )
    .await
    .map_err(|_| "Worker registration timed out")?
    .map_err(|e| e.to_string())?;
    let info: serde_json::Value =
        serde_json::from_str(&line).map_err(|_| "Invalid worker registration")?;
    let address = info["address"]
        .as_str()
        .ok_or("Missing worker address")?
        .into();
    let key = info["key"].as_str().ok_or("Missing worker key")?.to_owned();
    Ok((address, key))
}

// The persistent tray owns discovery, including when its management window is closed.
pub(crate) async fn serve_worker_jobs() {
    use tsunagi_ai::broker::{Job, Message, Outcome};
    let socket = crate::agent::resolve_socket();
    let rpc = |msg: Message| {
        let socket = socket.clone();
        async move {
            let raw = serde_json::to_string(&msg).map_err(|_| "Invalid worker request")?;
            tsunagi::ipc::ai(&socket, "codex-worker", raw)
                .await
                .map_err(|e| e.to_string())
        }
    };
    loop {
        let request = rpc(Message::Poll)
            .await
            .ok()
            .and_then(|s| serde_json::from_str::<Option<(u64, Job)>>(&s).ok())
            .flatten();
        if let Some((ticket, job)) = request {
            let mut registration = PendingWorker(None);
            let result = async {
                let kind = match &job {
                    Job::Scan { cli } | Job::Start { cli, .. } => *cli,
                };
                let scan = codex_search::scan(String::new(), false, kind).await?;
                match job {
                    Job::Scan { .. } => Ok(Outcome::Scanned(
                        scan.installs
                            .into_iter()
                            .map(|i| (i.path.display().to_string(), i.status))
                            .collect(),
                    )),
                    Job::Start { selection, .. } => {
                        let chosen = if selection.is_empty() {
                            scan.selected.and_then(|i| scan.installs.get(i))
                        } else {
                            scan.installs
                                .iter()
                                .find(|i| i.path.to_str() == Some(selection.as_str()))
                        }
                        .ok_or("CLI installation unavailable on this device")?;
                        let (address, key) =
                            launch_worker(chosen.path.clone(), kind, &mut registration).await?;
                        Ok(Outcome::Started { address, key })
                    }
                }
            }
            .await;
            if rpc(Message::Complete { ticket, result }).await.is_ok() {
                registration.0.take();
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}
