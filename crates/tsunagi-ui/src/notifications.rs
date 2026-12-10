//! Transient UI events. Other consumers can subscribe independently of the overlay.
use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};
use tokio::sync::broadcast;

/// Successful actions and user-facing failures.
pub type Notice = Result<String, String>;

/// A bounded event channel and its compact default renderer.
pub struct Notifications {
    tx: broadcast::Sender<Notice>,
    rx: broadcast::Receiver<Notice>,
    stack: VecDeque<(Notice, Instant)>,
}

impl Default for Notifications {
    fn default() -> Self {
        let (tx, rx) = broadcast::channel(32);
        Self {
            tx,
            rx,
            stack: Default::default(),
        }
    }
}

impl Notifications {
    /// Producers and alternative consumers share this sender.
    pub fn channel(&self) -> broadcast::Sender<Notice> {
        self.tx.clone()
    }

    fn receive(&mut self, now: Instant) {
        self.stack
            .retain(|(_, at)| now.duration_since(*at) < Duration::from_secs(8));
        loop {
            match self.rx.try_recv() {
                Ok(event) => {
                    if self.stack.iter().any(|(old, _)| old == &event) {
                        continue;
                    }
                    self.stack.push_front((event, now));
                    self.stack.truncate(3);
                }
                Err(broadcast::error::TryRecvError::Lagged(_)) => continue,
                Err(_) => break,
            }
        }
    }

    /// Draw a dismissible stack over the window without changing panel geometry.
    pub fn show(&mut self, ctx: &egui::Context) {
        let now = Instant::now();
        self.receive(now);
        if self.stack.is_empty() {
            return;
        }
        let mut close = None;
        egui::Area::new("notice stack".into())
            .anchor(egui::Align2::RIGHT_TOP, [-8., 8.])
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                for (i, (notice, at)) in self.stack.iter().enumerate() {
                    let (message, glyph, color) = match notice {
                        Ok(s) => (
                            s,
                            egui_phosphor::regular::CHECK_CIRCLE,
                            ui.visuals().hyperlink_color,
                        ),
                        Err(s) => (
                            s,
                            egui_phosphor::regular::WARNING_CIRCLE,
                            ui.visuals().error_fg_color,
                        ),
                    };
                    egui::Frame::popup(ui.style()).show(ui, |ui| {
                        ui.set_max_width((ctx.screen_rect().width() - 48.).clamp(72., 290.));
                        ui.horizontal_top(|ui| {
                            ui.colored_label(color, glyph);
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
                                if ui.small_button(egui_phosphor::regular::X).clicked() {
                                    close = Some(i);
                                }
                                let mut job = egui::WidgetText::from(message.as_str())
                                    .into_layout_job(
                                        ui.style(),
                                        egui::FontSelection::Default,
                                        egui::Align::Min,
                                    );
                                job.wrap.max_rows = 3;
                                job.wrap.break_anywhere = false;
                                crate::widgets::hint(
                                    ui.add(egui::Label::new(job).wrap().selectable(true)),
                                    message,
                                );
                            });
                        });
                    });
                    ctx.request_repaint_after(
                        Duration::from_secs(8).saturating_sub(now.duration_since(*at)),
                    );
                }
            });
        if let Some(i) = close {
            self.stack.remove(i);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn repeated_errors_share_one_card_and_stacks_expire() {
        let mut notices = Notifications::default();
        let now = Instant::now();
        for i in [1, 2, 3, 4, 4] {
            assert!(notices.channel().send(Err(i.to_string())).is_ok());
        }
        notices.receive(now);
        assert_eq!(notices.stack.len(), 3);
        notices.receive(now + Duration::from_secs(8));
        assert!(notices.stack.is_empty());
    }
}
