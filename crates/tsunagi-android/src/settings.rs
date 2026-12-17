//! Airs endpoint management for the active Tsunagi profile.
#[cfg(any(test, feature = "airs-apk"))]
use std::time::{Duration, Instant};
use tsunagi::identity::Profiles;
use tsunagi_ai::Command;

/// Binder payload limit, leaving room for other calls in the shared transaction buffer.
pub const IPC_LIMIT: usize = 256 * 1024;

/// A local settings gesture, executed by the service-owned gateway.
#[derive(serde::Serialize, serde::Deserialize)]
pub enum Action {
    /// Open the active profile's loopback conversation gateway.
    Workspace,
    /// Refresh the active profile and its endpoint catalog together.
    Refresh,
    /// Apply an endpoint command only to the profile shown when it was issued.
    Ai {
        /// Expected signing profile.
        profile: String,
        /// Existing AI management protocol command.
        command: Command,
    },
}

/// Public management state; never includes saved API keys.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Snapshot {
    /// Local profile choices and active identity.
    pub profiles: Profiles,
    /// Endpoint catalog for that same identity.
    pub ai: tsunagi_ai::Snapshot,
}
/// Bounded, asynchronous acknowledgement from the gateway.
pub type Response = tokio::sync::oneshot::Receiver<Result<Snapshot, String>>;

#[cfg(any(test, feature = "airs-apk"))]
#[derive(Default)]
pub(crate) struct Settings {
    pub(crate) snapshot: Option<Snapshot>,
    pending: Option<Response>,
    action: Option<Action>,
    checked: Option<Instant>,
    error: Option<String>,
    pub(crate) catalog: tsunagi_ui::ai::Catalog,
    saving: bool,
    scanning: bool,
    checking: Option<String>,
}

#[cfg(any(test, feature = "airs-apk"))]
impl Settings {
    pub(crate) fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }
    pub(crate) fn poll(&mut self, submit: impl FnOnce(Action) -> Response) {
        if let Some(rx) = &mut self.pending {
            let result = match rx.try_recv() {
                Ok(result) => result,
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => return,
                Err(_) => Err("Agent stopped. Try again when it reconnects.".into()),
            };
            self.pending = None;
            self.checked = Some(Instant::now());
            match result {
                Ok(snapshot) => {
                    if self.saving {
                        self.catalog.editor = None;
                    }
                    if self
                        .snapshot
                        .as_ref()
                        .is_some_and(|s| s.profiles.active != snapshot.profiles.active)
                    {
                        self.catalog = tsunagi_ui::ai::Catalog {
                            manage: true,
                            ..Default::default()
                        };
                    }
                    if self.snapshot.is_none() {
                        self.catalog.manage = true;
                    }
                    if self.scanning
                        && let Some(edit) = &mut self.catalog.editor
                    {
                        edit.installs.clone_from(&snapshot.ai.installations);
                    }
                    if let Some(id) = self.checking.take()
                        && let Some(row) = snapshot.ai.mine.iter().find(|r| r.id == id)
                    {
                        self.catalog.worker_status = Some(tsunagi_ui::ai::WorkerCheck {
                            url: row.url.clone(),
                            address: row.address.clone(),
                            status: row.codex_status,
                        });
                    }
                    self.catalog.view = Some(std::sync::Arc::new(snapshot.ai.clone()));
                    self.catalog.error = None;
                    self.snapshot = Some(snapshot);
                    self.error = None;
                }
                Err(error) => {
                    self.catalog.error = Some(error.clone());
                    self.error = Some(error);
                }
            }
            self.saving = false;
            self.scanning = false;
            self.checking = None;
            self.catalog.busy = false;
            self.catalog.testing = None;
        }
        let action = self.action.take().or_else(|| {
            self.checked
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(3))
                .then_some(Action::Refresh)
        });
        if let Some(action) = action {
            self.saving = match &action {
                Action::Ai { command, .. } => {
                    matches!(command, Command::Save { .. })
                        || matches!(command, Command::OnDevice { command, .. } if matches!(command.as_ref(), Command::Save { .. }))
                }
                _ => false,
            };
            if let Action::Ai { command, .. } = &action {
                let inner = match command {
                    Command::OnDevice { command, .. } => command.as_ref(),
                    c => c,
                };
                self.scanning = matches!(inner, Command::ScanCodex | Command::ScanClaude);
                self.checking = if let Command::CodexStatus { id } = inner {
                    Some(id.clone())
                } else {
                    None
                };
                if let Command::Test {
                    peer,
                    endpoint,
                    model,
                } = inner
                {
                    self.catalog.testing = Some((peer.clone(), endpoint.clone(), model.clone()));
                }
            }
            self.catalog.busy = true;
            self.pending = Some(submit(action));
        }
    }

    fn busy(&self) -> bool {
        self.pending.is_some() || self.action.is_some()
    }

    pub(crate) fn show(&mut self, ui: &mut egui::Ui) {
        let Some(command) = tsunagi_ui::ai::show(ui, &mut self.catalog, false) else {
            return;
        };
        let Some(snapshot) = &self.snapshot else {
            return;
        };
        if self.busy() {
            return;
        }
        let host = self
            .catalog
            .editor
            .as_ref()
            .map(|e| e.host.clone())
            .or_else(|| {
                snapshot
                    .ai
                    .mine
                    .iter()
                    .find(|r| Some(&r.url) == self.catalog.selected.as_ref())
                    .map(|r| r.peer.clone())
            });
        let command = if matches!(
            command,
            Command::Save { .. }
                | Command::Delete { .. }
                | Command::CodexStatus { .. }
                | Command::Publish { .. }
                | Command::Share { .. }
                | Command::ScanCodex
                | Command::ScanClaude
        ) {
            on_device(
                &snapshot.ai.device,
                host.as_deref().unwrap_or(&snapshot.ai.device),
                command,
            )
        } else {
            command
        };
        self.action = Some(Action::Ai {
            profile: snapshot.profiles.active.to_string(),
            command,
        });
    }
}

#[cfg(any(test, feature = "airs-apk"))]
fn on_device(local: &str, host: &str, command: Command) -> Command {
    if host == local {
        command
    } else {
        Command::OnDevice {
            peer: host.into(),
            command: Box::new(command),
        }
    }
}

#[cfg(test)]
#[path = "settings_tests.rs"]
mod tests;
