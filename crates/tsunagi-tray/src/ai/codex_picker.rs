use super::codex_search::{self, Scan};
use eframe::egui;
use egui_phosphor::regular as icon;
use tokio::sync::oneshot;
use tsunagi_ai::codex_cli::CliStatus;

#[derive(Default)]
pub(super) struct Picker {
    checked: bool,
    requested: bool,
    pending: Option<oneshot::Receiver<Result<Scan, String>>>,
    result: Option<Scan>,
    error: Option<String>,
}

pub(super) use tsunagi_ui::ai::indicators;

impl Picker {
    fn invalidate(&mut self) {
        self.pending = None;
        self.result = None;
        self.error = None;
    }

    pub fn field(&mut self, ui: &mut egui::Ui, input: &mut String) {
        let worker = input.trim().parse::<std::net::SocketAddr>().is_ok();
        if !self.checked {
            self.checked = true;
            self.requested = !worker;
        }
        ui.horizontal(|ui| {
            let width = (ui.available_width() - 88.).max(60.);
            let field = ui.add(
                egui::TextEdit::singleline(input)
                    .hint_text("CLI executable path")
                    .desired_width(width),
            );
            if field.changed() {
                self.invalidate();
                self.requested = false;
            }
            if field.lost_focus() && !worker && self.result.is_none() && self.pending.is_none() {
                self.requested = true;
            }
            if ui
                .add(
                    egui::Button::new(icon::MAGNIFYING_GLASS)
                        .small()
                        .frame(false),
                )
                .on_hover_text("Find CLI installations and check sign-in")
                .clicked()
            {
                self.requested = true;
            }
            if self.pending.is_some() {
                ui.add(egui::Spinner::new().size(14.));
            } else if !worker {
                let status = self.result.as_ref().map(|scan| {
                    scan.selected
                        .map(|i| scan.installs[i].status)
                        .unwrap_or(CliStatus::Unavailable)
                });
                indicators(ui, status);
            }
        });
        if let Some(message) = &self.error {
            ui.colored_label(ui.visuals().error_fg_color, message);
        }
        if let Some(scan) = &mut self.result
            && (scan.installs.len() > 1 || (scan.selected.is_none() && !scan.installs.is_empty()))
        {
            egui::ComboBox::from_id_salt("codex-installations")
                .selected_text(format!("Installations ({})", scan.installs.len()))
                .show_ui(ui, |ui| {
                    for (i, install) in scan.installs.iter().enumerate() {
                        ui.horizontal(|ui| {
                            indicators(ui, Some(install.status));
                            let path = install.path.to_string_lossy();
                            if ui
                                .add(
                                    egui::Button::new(path.as_ref())
                                        .selected(Some(i) == scan.selected)
                                        .truncate()
                                        .frame(false),
                                )
                                .on_hover_text(path.as_ref())
                                .clicked()
                            {
                                *input = path.into_owned();
                                scan.selected = Some(i);
                                ui.close_menu();
                            }
                        });
                    }
                });
        }
    }

    pub fn update(
        &mut self,
        ctx: &egui::Context,
        input: &mut String,
        runtime: &tokio::runtime::Handle,
        kind: tsunagi_ai::codex_cli::CliKind,
    ) {
        if std::mem::take(&mut self.requested) {
            let (mut tx, rx) = oneshot::channel();
            self.pending = Some(rx);
            self.result = None;
            self.error = None;
            let query = input.clone();
            let ctx = ctx.clone();
            runtime.spawn(async move {
                tokio::select! {
                    _ = tx.closed() => {},
                    result = codex_search::scan(query, true,kind) => { let _ = tx.send(result); ctx.request_repaint(); }
                }
            });
        }
        let Some(rx) = &mut self.pending else { return };
        match rx.try_recv() {
            Ok(Ok(scan)) => {
                if input.trim().is_empty()
                    && let Some(i) = scan.selected
                {
                    *input = scan.installs[i].path.to_string_lossy().into_owned();
                }
                self.result = Some(scan);
            }
            Ok(Err(message)) => self.error = Some(message),
            Err(oneshot::error::TryRecvError::Empty) => return,
            Err(oneshot::error::TryRecvError::Closed) => {
                self.error = Some("CLI search interrupted".into())
            }
        }
        self.pending = None;
        ctx.request_repaint();
    }
}

impl tsunagi_ui::ai::CliPicker for Picker {
    fn field(&mut self, ui: &mut egui::Ui, input: &mut String) {
        Picker::field(self, ui, input);
    }
}
