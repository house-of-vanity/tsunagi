use crate::webui::Status;
use eframe::egui;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Action {
    Start,
    Restart,
    Stop,
}
fn control_size(ui: &egui::Ui) -> egui::Vec2 {
    let style = egui::TextStyle::Body.resolve(ui.style());
    let width = ui
        .painter()
        .layout_no_wrap("Start Open WebUI".into(), style, ui.visuals().text_color())
        .size()
        .x;
    let height = ui
        .spacing()
        .interact_size
        .y
        .max(ui.text_style_height(&egui::TextStyle::Button));
    let link_label = format!("{} Open WebUI", egui_phosphor::regular::LINK);
    let link_width = ui
        .painter()
        .layout_no_wrap(
            link_label,
            egui::TextStyle::Body.resolve(ui.style()),
            ui.visuals().hyperlink_color,
        )
        .size()
        .x;
    egui::vec2(
        (width + 2. * ui.spacing().button_padding.x).max(link_width + 40.),
        height,
    )
}

/// Keep catalog and server actions on opposite edges. Very narrow views wrap.
pub(super) fn row(
    ui: &mut egui::Ui,
    status: &Status,
    counts: Option<(usize, usize)>,
) -> (bool, Option<Action>) {
    let size = if crate::webui::SUPPORTED {
        control_size(ui)
    } else {
        egui::Vec2::ZERO
    };
    ui.horizontal_wrapped(|ui| {
        let catalog = ui.link("AI endpoints");
        let summary = counts.map(|(endpoints, models)| {
            let endpoint_label = if endpoints == 1 {
                "endpoint"
            } else {
                "endpoints"
            };
            let model_label = if models == 1 { "model" } else { "models" };
            format!("{endpoints} {endpoint_label} · {models} {model_label}")
        });
        let catalog = catalog.on_hover_text(
            summary
                .as_deref()
                .unwrap_or("Browse this network’s AI endpoints"),
        );
        if let Some(summary) = summary {
            let font = egui::TextStyle::Small.resolve(ui.style());
            let width = ui
                .painter()
                .layout_no_wrap(summary.clone(), font, ui.visuals().weak_text_color())
                .size()
                .x;
            if ui.available_size_before_wrap().x >= width + ui.spacing().item_spacing.x + size.x {
                ui.small(summary);
            }
        }
        if !crate::webui::SUPPORTED {
            return (catalog.clicked(), None);
        }
        let gap = (ui.available_size_before_wrap().x - size.x).floor();
        if gap > 0. {
            ui.add_space(gap);
        }
        (
            catalog.clicked(),
            control(ui, status, counts.is_some(), size).1,
        )
    })
    .inner
}

/// All states occupy the longest label's footprint, including on a wrapping row.
fn control(
    ui: &mut egui::Ui,
    status: &Status,
    enabled: bool,
    size: egui::Vec2,
) -> (egui::Response, Option<Action>) {
    let link_label = format!("{} Open WebUI", egui_phosphor::regular::LINK);
    let (rect, slot) = ui.allocate_exact_size(size, egui::Sense::hover());
    let mut child = ui.new_child(egui::UiBuilder::new().max_rect(rect).layout(
        egui::Layout::centered_and_justified(egui::Direction::LeftToRight),
    ));
    let start = match status {
        Status::Ready(url) => {
            let mut left = rect;
            left.max.x -= 40.;
            let mut link = child.new_child(egui::UiBuilder::new().max_rect(left).layout(
                egui::Layout::centered_and_justified(egui::Direction::LeftToRight),
            ));
            link.add(egui::Hyperlink::from_label_and_url(link_label, url));
            let mut right = rect;
            right.min.x = rect.right() - 18.;
            let stop = child.put(
                right,
                egui::Link::new(
                    egui::RichText::new(egui_phosphor::regular::X)
                        .color(egui::Color32::from_rgb(180, 110, 82)),
                ),
            );
            stop.widget_info(|| {
                egui::WidgetInfo::labeled(egui::WidgetType::Link, true, "Stop Open WebUI")
            });
            if stop.on_hover_text("Stop and unload Open WebUI").clicked() {
                return (slot, Some(Action::Stop));
            }
            right.max.x = right.min.x - 2.;
            right.min.x = left.max.x + 2.;
            let restart = child.put(
                right,
                egui::Link::new(egui_phosphor::regular::ARROW_CLOCKWISE),
            );
            restart.widget_info(|| {
                egui::WidgetInfo::labeled(egui::WidgetType::Link, true, "Restart Open WebUI")
            });
            restart
                .on_hover_text("Restart Open WebUI")
                .clicked()
                .then_some(Action::Restart)
        }
        Status::Starting | Status::PreparingRuntime | Status::Restarting | Status::Stopping => {
            let response = child.add_enabled(
                false,
                egui::Label::new(if matches!(status, Status::Stopping) {
                    "Stopping…"
                } else if matches!(status, Status::Restarting) {
                    "Restarting…"
                } else {
                    "Starting…"
                }),
            );
            let spinner = egui::Rect::from_center_size(
                egui::pos2(rect.left() + 10., rect.center().y),
                egui::vec2(12., 12.),
            );
            egui::Spinner::new().paint_at(&child, spinner);
            response.on_disabled_hover_text(match status {
                Status::PreparingRuntime => "Preparing the Python runtime and Open WebUI files",
                Status::Restarting => "Restarting this network's Open WebUI server",
                Status::Stopping => "Unloading this network's Open WebUI server",
                _ => "Waiting for the local Open WebUI server to respond",
            });
            None
        }
        Status::Idle | Status::Failed(_) => {
            let label = if matches!(status, Status::Idle) {
                "Start Open WebUI"
            } else {
                "Retry"
            };
            let mut action = child.new_child(
                egui::UiBuilder::new()
                    .max_rect(rect)
                    .layout(egui::Layout::right_to_left(egui::Align::Center)),
            );
            action
                .add_enabled(enabled, egui::Link::new(label))
                .clicked()
                .then_some(Action::Start)
        }
    };
    (slot, start)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starting_ready_and_retry_fit_the_start_slot_without_moving_the_next_row() {
        for width in [245., 340., 620.] {
            let ctx = egui::Context::default();
            let mut reference = None;
            for status in [
                Status::Idle,
                Status::Starting,
                Status::Stopping,
                Status::PreparingRuntime,
                Status::Restarting,
                Status::Ready("http://127.0.0.1:1234".into()),
                Status::Failed("error".into()),
            ] {
                let out = ctx.run(
                    egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(width, 240.),
                        )),
                        ..Default::default()
                    },
                    |ctx| {
                        egui::CentralPanel::default().show(ctx, |ui| {
                            let top = ui.next_widget_position().y;
                            assert_eq!(row(ui, &status, Some((2, 3))), (false, None));
                            let geometry = ui.label("Next row").rect.top() - top;
                            assert!(geometry < 30., "AI controls wrapped at {width} points");
                            if let Some(first) = reference {
                                assert_eq!(geometry, first);
                            } else {
                                reference = Some(geometry);
                            }
                        });
                    },
                );
                assert!(out.platform_output.commands.is_empty());
            }
        }
    }

    #[test]
    fn only_a_click_on_the_ready_link_can_open_the_browser() {
        let ctx = egui::Context::default();
        let url = "http://127.0.0.1:53120";
        let draw = |status: &Status, events: Vec<egui::Event>| {
            let mut slot = egui::Rect::NOTHING;
            let mut launch = None;
            let out = ctx.run(
                egui::RawInput {
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        ui.horizontal(|ui| {
                            let (response, start) = control(ui, status, true, control_size(ui));
                            slot = response.rect;
                            launch = start;
                        });
                    });
                },
            );
            (slot, launch, out.platform_output.commands)
        };
        for status in [Status::Idle, Status::Starting, Status::Ready(url.into())] {
            let (rect, _, commands) = draw(&status, vec![]);
            assert!(commands.is_empty());
            let pos = rect.center();
            let button = |pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: Default::default(),
            };
            draw(&status, vec![egui::Event::PointerMoved(pos), button(true)]);
            let (_, launch, commands) = draw(&status, vec![button(false)]);
            assert_eq!(
                launch,
                matches!(status, Status::Idle).then_some(Action::Start)
            );
            let opened = commands
                .iter()
                .filter(|c| matches!(c,egui::OutputCommand::OpenUrl(u) if u.url==url))
                .count();
            assert_eq!(opened, usize::from(matches!(status, Status::Ready(_))));
            if matches!(status, Status::Ready(_)) {
                for (offset, expected) in [(27., Action::Restart), (8., Action::Stop)] {
                    let at = egui::pos2(rect.right() - offset, rect.center().y);
                    let event = |pressed| egui::Event::PointerButton {
                        pos: at,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: Default::default(),
                    };
                    draw(&status, vec![egui::Event::PointerMoved(at), event(true)]);
                    let (_, action, commands) = draw(&status, vec![event(false)]);
                    assert_eq!(action, Some(expected));
                    assert!(commands.is_empty());
                }
            }
        }
    }
}
