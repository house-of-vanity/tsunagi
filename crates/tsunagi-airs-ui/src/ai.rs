//! Shared endpoint catalog and forms. Platform adapters own execution and IPC.
use std::{sync::Arc, time::Instant};
use tsunagi_ai::{Snapshot, codex_cli::CliKind};

/// The one platform-specific editor: discovering a CLI on this device.
pub trait CliPicker: Default {
    /// Whether this platform can launch a local CLI worker.
    const LOCAL: bool = true;
    /// Draw the native executable picker, without blocking the UI.
    fn field(&mut self, ui: &mut egui::Ui, input: &mut String);
}
/// Phones can configure and use CLI workers on paired desktops.
#[derive(Default)]
pub struct RemoteCli;
impl CliPicker for RemoteCli {
    const LOCAL: bool = false;
    fn field(&mut self, ui: &mut egui::Ui, _: &mut String) {
        ui.label("Choose a paired desktop as the serving device for this CLI.");
    }
}
#[allow(missing_docs)]
#[derive(Default)]
pub struct Editor<P: CliPicker = RemoteCli> {
    pub host: String,
    pub installs: Vec<(String, tsunagi_ai::codex_cli::CliStatus)>,
    pub id: Option<String>,
    pub name: String,
    pub codex: bool,
    pub cli: CliKind,
    pub address: String,
    pub executable: String,
    pub picker: P,
    pub key: zeroize::Zeroizing<String>,
}
#[allow(missing_docs)]
pub struct WorkerCheck {
    pub url: String,
    pub address: Option<String>,
    pub status: Option<tsunagi_ai::codex_cli::CliStatus>,
}
#[allow(missing_docs)]
#[derive(Default)]
pub struct Catalog<P: CliPicker = RemoteCli> {
    pub open: bool,
    pub filter: Option<String>,
    pub editor: Option<Editor<P>>,
    pub delete: Option<String>,
    pub selected: Option<String>,
    pub manage: bool,
    pub loaded: Option<String>,
    pub view: Option<Arc<Snapshot>>,
    // Keep an explicit owner check across periodic catalog refreshes. The URL
    // identifies the peer/endpoint and the address identifies its current worker.
    pub worker_status: Option<WorkerCheck>,
    pub busy: bool,
    pub refresh: Option<Instant>,
    pub error: Option<String>,
    pub testing: Option<(String, String, String)>,
}

use egui_phosphor::regular as icon;
use tsunagi_ai::codex_cli::CliStatus;
/// Executable and sign-in state from an explicit worker check.
pub fn indicators(ui: &mut egui::Ui, status: Option<CliStatus>) {
    let ok = egui::Color32::from_rgb(83, 185, 120);
    let weak = ui.visuals().weak_text_color();
    let (binary, label) = match status {
        None => (weak, "CLI status unknown"),
        Some(CliStatus::Unavailable) => (ui.visuals().error_fg_color, "CLI missing or cannot run"),
        _ => (ok, "CLI found and executable"),
    };
    ui.colored_label(binary, icon::TERMINAL_WINDOW)
        .on_hover_text(label);
    let (color, label) = match status {
        Some(CliStatus::SignedIn) => (ok, "CLI signed in"),
        Some(CliStatus::LoginRequired) => (
            ui.visuals().warn_fg_color,
            "Sign-in required. Sign in to this CLI as this user, then check again.",
        ),
        Some(CliStatus::LoginUnknown) => (
            ui.visuals().warn_fg_color,
            "Could not verify sign-in. Check the CLI login status.",
        ),
        _ => (weak, "Sign-in status unknown"),
    };
    ui.colored_label(color, icon::KEY).on_hover_text(label);
}

mod catalog;
pub use catalog::show;
/// Compact live catalog for the home tile. The same model can be served by several devices.
pub fn model_summary(ui: &mut egui::Ui, view: &tsunagi_ai::Snapshot) {
    let mut routes = std::collections::BTreeMap::new();
    for row in view.mine.iter().chain(&view.rows).filter(|r| r.online) {
        for model in row.models.iter().filter(|m| m.kind == "llm") {
            routes.entry((&model.id, &row.peer, &row.id)).or_insert(row);
        }
    }
    if routes.is_empty() {
        ui.weak("No available models");
    } else {
        for ((model, _, _), row) in routes.iter().take(3) {
            ui.horizontal(|ui| {
                ui.add(
                    egui::Label::new(egui::RichText::new(&row.peer_name).small().weak()).truncate(),
                );
                ui.add(egui::Label::new(model.as_str()).truncate())
                    .on_hover_text(format!("{} · {}", row.name, model));
            });
        }
        if routes.len() > 3 {
            ui.weak(format!("+{} more in Endpoints", routes.len() - 3));
        }
    }
}
