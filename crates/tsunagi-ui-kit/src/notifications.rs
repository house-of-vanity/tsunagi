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

fn lifetime(notice: &Notice) -> Duration {
    Duration::from_secs(if notice.is_err() { 5 } else { 3 })
}

fn swiped_right(delta: egui::Vec2) -> bool {
    delta.x >= 48. && delta.x > delta.y.abs() * 1.3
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
            .retain(|(note, at)| now.duration_since(*at) < lifetime(note));
        loop {
            match self.rx.try_recv() {
                Ok(event) => {
                    if self.stack.iter().any(|(old, _)| old == &event) {
                        continue;
                    }
                    self.stack.push_front((event, now));
                    self.stack.truncate(2);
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
            .movable(false)
            .anchor(
                egui::Align2::RIGHT_TOP,
                [
                    -6.,
                    ctx.data(|d| d.get_temp::<f32>(egui::Id::new("notice top inset")))
                        .unwrap_or(6.),
                ],
            )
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
                    let card = egui::Frame::popup(ui.style())
                        .inner_margin(5.)
                        .show(ui, |ui| {
                            ui.set_max_width((ctx.screen_rect().width() - 48.).clamp(72., 290.));
                            ui.horizontal_top(|ui| {
                                ui.colored_label(color, glyph);
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Min),
                                    |ui| {
                                        if ui.small_button(egui_phosphor::regular::X).clicked() {
                                            close = Some(i);
                                        }
                                        let mut job = egui::WidgetText::from(message.as_str())
                                            .into_layout_job(
                                                ui.style(),
                                                egui::FontSelection::Default,
                                                egui::Align::Min,
                                            );
                                        job.wrap.max_rows = 2;
                                        job.wrap.break_anywhere = false;
                                        crate::widgets::hint(
                                            ui.add(egui::Label::new(job).wrap().selectable(true)),
                                            message,
                                        );
                                    },
                                );
                            });
                        });
                    if ctx.os() == egui::os::OperatingSystem::Android {
                        let id = egui::Id::new(("notice gesture", at, message));
                        let events = ui.input(|i| i.events.clone());
                        for event in &events {
                            if let egui::Event::PointerButton {
                                pos,
                                button: egui::PointerButton::Primary,
                                pressed,
                                ..
                            } = event
                            {
                                if *pressed && card.response.rect.contains(*pos) {
                                    ui.data_mut(|d| d.insert_temp(id, *pos));
                                } else if !pressed
                                    && let Some(start) =
                                        ui.data_mut(|d| d.remove_temp::<egui::Pos2>(id))
                                    && swiped_right(*pos - start)
                                {
                                    close = Some(i);
                                }
                            }
                        }
                    }
                    ctx.request_repaint_after(
                        lifetime(notice).saturating_sub(now.duration_since(*at)),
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
        assert_eq!(notices.stack.len(), 2);
        assert!(swiped_right(egui::vec2(54., 8.)));
        assert!(!swiped_right(egui::vec2(-54., 8.)));
        assert!(!swiped_right(egui::vec2(54., 70.)));
        notices.receive(now + Duration::from_secs(5));
        assert!(notices.stack.is_empty());
    }
}
