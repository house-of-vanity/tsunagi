//! Native network AI controls. Every blocking operation is dispatched off the UI thread.
use crate::webui::{self, Status};
use eframe::egui;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tsunagi_ai::{Command, EndpointRow, Snapshot};

#[derive(Default)]
struct Editor {
    id: Option<String>,
    name: String,
    codex: bool,
    address: String,
    key: String,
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
    fn request(&self, ctx: &egui::Context, id: &str, cmd: Command) {
        let net = id.to_owned();
        let data = self.nets.clone();
        let ctx = ctx.clone();
        self.runtime.spawn(async move {
            let saving = matches!(&cmd, Command::Save { .. });
            let result = request(&net, cmd).await;
            let mut nets = data.lock().unwrap_or_else(|e| e.into_inner());
            let state = nets.entry(net).or_default();
            match result {
                Ok(view) => {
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
        }
    }
    pub(crate) fn card(&self, ui: &mut egui::Ui, id: &str, owner: &str) {
        let mut nets = self.nets.lock().unwrap_or_else(|e| e.into_inner());
        let state = nets.entry(id.into()).or_default();
        let mut fetch = false;
        if !state.busy
            && state
                .refresh
                .is_none_or(|t| t.elapsed() > Duration::from_secs(3))
            && (state.view.is_some() || state.error.is_none())
        {
            state.busy = true;
            fetch = true;
        }
        if state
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
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 3.;
            ui.strong("Network AI");
            if let Some(view) = &state.view {
                ui.small(format!(
                    "{} endpoints · {} models",
                    view.rows.len(),
                    view.rows.iter().map(|r| r.models.len()).sum::<usize>()
                ))
                .on_hover_text("Published endpoints / loaded models");
            }
            if ui.small_button("Endpoints…").clicked() {
                state.open = true;
                state.filter = None;
                if state.error.is_some() {
                    state.refresh = None;
                    state.error = None;
                }
            }
            if let Some(action) = launch::control(ui, &state.webui, state.view.is_some()).1 {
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
        });
        if let Some(e) = state.launch_error.as_ref().or(match &state.webui {
            Status::Failed(e) => Some(e),
            _ => None,
        }) {
            ui.colored_label(ui.visuals().error_fg_color, e);
        }
        if fetch {
            self.request(ui.ctx(), id, Command::List);
        }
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
                    .with_title("Network AI endpoints")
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
                        .show(ctx, |ui| catalog::show(ui, state))
                        .inner;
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
                        self.request(ctx, &id, cmd);
                    }
                },
            );
        }
    }
}
mod catalog;
mod launch;
async fn request(id: &str, mut cmd: Command) -> Result<Snapshot, String> {
    if let Command::Save {
        codex: true,
        address,
        key,
        ..
    } = &mut cmd
        && address.parse::<std::net::SocketAddr>().is_err()
    {
        let cli = std::env::current_exe()
            .map_err(|e| e.to_string())?
            .with_file_name(if cfg!(windows) { "tsng.exe" } else { "tsng" });
        let mut command = std::process::Command::new(cli);
        webui::background(&mut command);
        command.arg("ai-worker").arg(if address.is_empty() {
            "codex"
        } else {
            address.as_str()
        });
        let mut child = tokio::process::Command::from(command)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .stdin(std::process::Stdio::null())
            .spawn()
            .map_err(|e| e.to_string())?;
        use tokio::io::AsyncBufReadExt;
        let mut line = String::new();
        let out = child
            .stdout
            .take()
            .ok_or("Worker registration pipe unavailable")?;
        tokio::time::timeout(
            Duration::from_secs(8),
            tokio::io::BufReader::new(out).read_line(&mut line),
        )
        .await
        .map_err(|_| "Worker registration timed out")?
        .map_err(|e| e.to_string())?;
        let info: serde_json::Value =
            serde_json::from_str(&line).map_err(|_| "Invalid worker registration")?;
        *address = info["address"]
            .as_str()
            .ok_or("Missing worker address")?
            .into();
        *key = Some(info["key"].as_str().ok_or("Missing worker key")?.into());
    }
    let payload = serde_json::to_string(&cmd).map_err(|_| "Cannot encode AI command")?;
    let reply = tsunagi::ipc::ai(&crate::agent::resolve_socket(), id, payload)
        .await
        .map_err(|e| format!("AI management unavailable: {e}"))?;
    serde_json::from_str(&reply).map_err(|_| "Invalid AI management response".into())
}
