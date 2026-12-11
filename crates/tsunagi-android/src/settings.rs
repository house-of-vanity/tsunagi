//! Profile and endpoint management in the phone's single viewport.
use std::time::{Duration, Instant};
use tsunagi::identity::{ProfileAction, Profiles};
use tsunagi_ai::Command;

/// A local settings gesture, executed by the service-owned gateway.
pub enum Action {
    /// Refresh the active profile and its endpoint catalog together.
    Refresh,
    /// Select or create a signing profile.
    Profile(ProfileAction),
    /// Apply an endpoint command only to the profile shown when it was issued.
    Ai {
        /// Expected signing profile.
        profile: String,
        /// Existing AI management protocol command.
        command: Command,
    },
}

/// Public management state; never includes saved API keys.
pub struct Snapshot {
    /// Local profile choices and active identity.
    pub profiles: Profiles,
    /// Endpoint catalog for that same identity.
    pub ai: tsunagi_ai::Snapshot,
}
/// Bounded, asynchronous acknowledgement from the gateway.
pub type Response = tokio::sync::oneshot::Receiver<Result<Snapshot, String>>;

#[derive(Default)]
pub(crate) struct Settings {
    pub(crate) snapshot: Option<Snapshot>,
    pending: Option<Response>,
    action: Option<Action>,
    checked: Option<Instant>,
    error: Option<String>,
    pub(crate) catalog: tsunagi_ui::ai::Catalog,
    new_profile: String,
    profile_actions: tsunagi_ui::profiles::Actions,
    saving: bool,
    scanning: bool,
    checking: Option<String>,
}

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

    pub(crate) fn profile_menu(&mut self, ui: &mut egui::Ui) {
        let label = self
            .snapshot
            .as_ref()
            .and_then(|s| {
                s.profiles
                    .entries
                    .iter()
                    .find(|p| p.id == s.profiles.active)
            })
            .map_or("Profiles".into(), |p| p.name.clone());
        ui.add_enabled_ui(!self.busy() && self.snapshot.is_some(), |ui| {
            egui::menu::menu_custom_button(
                ui,
                egui::Button::new(format!(
                    "{}  {label}  {}",
                    egui_phosphor::regular::USER_CIRCLE,
                    egui_phosphor::regular::CARET_DOWN
                ))
                .truncate(),
                |ui| {
                    ui.set_width((ui.ctx().screen_rect().width() - 48.).clamp(160., 280.));
                    ui.spacing_mut().interact_size.y = 36.;
                    ui.strong("Active profile");
                    if let Some(snapshot) = &self.snapshot {
                        for profile in &snapshot.profiles.entries {
                            tsunagi_ui::widgets::menu_row(ui, |ui| {
                                let (editing, action) = self.profile_actions.row(
                                    ui,
                                    profile,
                                    snapshot.profiles.entries.len() > 1,
                                );
                                if let Some(action) = action {
                                    self.action = Some(Action::Profile(action));
                                }
                                if !editing {
                                    tsunagi_ui::widgets::row_start(ui, |ui| {
                                        if ui
                                            .selectable_label(
                                                profile.id == snapshot.profiles.active,
                                                &profile.name,
                                            )
                                            .clicked()
                                        {
                                            self.action = Some(Action::Profile(
                                                ProfileAction::Select(profile.id),
                                            ));
                                            ui.close_menu();
                                        }
                                    });
                                }
                            });
                        }
                    }
                    ui.separator();
                    ui.add(
                        egui::TextEdit::singleline(&mut self.new_profile)
                            .hint_text("New profile name")
                            .char_limit(96),
                    );
                    if ui
                        .add_enabled(
                            !self.new_profile.trim().is_empty(),
                            egui::Button::new("Create profile"),
                        )
                        .clicked()
                    {
                        self.action = Some(Action::Profile(ProfileAction::Create(
                            self.new_profile.trim().into(),
                        )));
                        self.new_profile.clear();
                        ui.close_menu();
                    }
                },
            )
            .response
            .on_hover_text(format!("Switch active profile · {label}"));
        });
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
