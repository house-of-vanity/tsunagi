use egui::{Color32, Pos2, Stroke};
use serde::Deserialize;

#[derive(Deserialize)]
pub(super) struct Drawing {
    width: f32,
    height: f32,
    #[serde(default)]
    alt: String,
    shapes: Vec<Primitive>,
}
#[derive(Deserialize)]
struct Primitive {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    x: f32,
    #[serde(default)]
    y: f32,
    #[serde(default)]
    w: f32,
    #[serde(default)]
    h: f32,
    color: Option<String>,
    fill: Option<String>,
    #[serde(default)]
    points: Vec<[f32; 2]>,
    #[serde(default)]
    text: String,
}
pub(super) enum Block {
    Pending(&'static str),
    Text(super::markdown::Body),
    Code { language: String, source: String },
    Figure(Drawing),
}
impl Drawing {
    fn parse(raw: &str) -> Option<Self> {
        if raw.len() > 32 * 1024 {
            return None;
        }
        let d: Self = serde_json::from_str(raw).ok()?;
        let limit = |v: f32| v.is_finite() && v.abs() <= 16384.;
        if !(1.0..=4096.).contains(&d.width)
            || !(1.0..=4096.).contains(&d.height)
            || d.alt.len() > 1024
            || d.shapes.len() > tsunagi::config::CHAT_DRAW_SHAPES
        {
            return None;
        }
        d.shapes
            .iter()
            .all(|s| {
                [s.x, s.y, s.w, s.h]
                    .into_iter()
                    .chain(s.points.iter().flatten().copied())
                    .all(limit)
                    && s.w >= 0.
                    && s.h >= 0.
                    && s.text.len() <= 1024
                    && s.points.len() <= 128
                    && match s.kind.as_str() {
                        "curve" => s.points.len() == 4,
                        "line" | "polyline" => s.points.len() >= 2,
                        "polygon" => s.points.len() >= 3,
                        "rect" | "ellipse" | "text" => true,
                        _ => false,
                    }
            })
            .then_some(d)
    }
    fn show(&self, ui: &mut egui::Ui) {
        let scale = (ui.available_width() / self.width)
            .min((ui.ctx().screen_rect().height() * 0.75).max(160.) / self.height);
        let (r, response) = ui.allocate_exact_size(
            egui::vec2(self.width, self.height) * scale,
            egui::Sense::hover(),
        );
        if !self.alt.is_empty() {
            response.on_hover_text(&self.alt);
        }
        if !ui.is_rect_visible(r) {
            return;
        }
        let painter = ui.painter().with_clip_rect(r.intersect(ui.clip_rect()));
        let pos = |x, y| r.min + egui::vec2(x, y) * scale;
        let color = |c: &Option<String>, default: Color32| {
            c.as_deref()
                .and_then(|v| Color32::from_hex(v).ok())
                .unwrap_or(default)
        };
        for s in &self.shapes {
            let ink = color(&s.color, ui.visuals().text_color());
            let stroke = Stroke::new(1.5 * scale, ink);
            let fill = color(&s.fill, Color32::TRANSPARENT);
            let area = egui::Rect::from_min_size(pos(s.x, s.y), egui::vec2(s.w, s.h) * scale);
            let points: Vec<Pos2> = s.points.iter().map(|p| pos(p[0], p[1])).collect();
            match s.kind.as_str() {
                "rect" => {
                    painter.rect(area, 2., fill, stroke, egui::StrokeKind::Inside);
                }
                "ellipse" => {
                    painter.add(egui::epaint::EllipseShape {
                        center: area.center(),
                        radius: area.size() / 2.,
                        fill,
                        stroke,
                    });
                }
                "text" => {
                    painter.text(
                        pos(s.x, s.y),
                        egui::Align2::LEFT_TOP,
                        &s.text,
                        egui::FontId::proportional((13. * scale).clamp(8., 22.)),
                        ink,
                    );
                }
                "polygon" => {
                    painter.add(egui::Shape::convex_polygon(points, fill, stroke));
                }
                "curve" => {
                    if let Ok(points) = points.try_into() {
                        painter.add(egui::epaint::CubicBezierShape::from_points_stroke(
                            points,
                            false,
                            Color32::TRANSPARENT,
                            stroke,
                        ));
                    }
                }
                _ => {
                    painter.add(egui::Shape::line(points, stroke));
                }
            }
        }
    }
}
fn fence(line: &str) -> Option<(u8, usize, &str)> {
    let head = line.trim_start_matches(' ');
    if line.len() - head.len() > 3 {
        return None;
    }
    let marker = *head.as_bytes().first()?;
    if !matches!(marker, b'`' | b'~') {
        return None;
    }
    let count = head.bytes().take_while(|c| *c == marker).count();
    Some((marker, count, head[count..].trim()))
}

fn completed(out: &mut Vec<Block>, language: &str, source: &str) {
    if language == "tsunagi-draw"
        && let Some(d) = Drawing::parse(source)
    {
        out.push(Block::Figure(d));
    } else {
        out.push(Block::Code {
            language: language.chars().take(32).collect(),
            source: source.into(),
        });
    }
}

pub(super) fn blocks(text: &str, streaming: bool) -> Vec<Block> {
    let mut out = Vec::new();
    let mut open = None;
    let mut start = 0;
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        let next = offset + line.len();
        if let Some((marker, count, info)) = fence(line) {
            if let Some((outer, width, language)) = open {
                if outer == marker && count >= width && info.is_empty() {
                    completed(&mut out, language, &text[start..offset]);
                    open = None;
                    start = next;
                }
            } else if count >= 3
                || (streaming && next == text.len() && !line.ends_with('\n') && info.is_empty())
            {
                let before = text[start..offset].trim_matches('\n');
                if !before.trim().is_empty() {
                    out.push(Block::Text(super::markdown::parse(before)));
                }
                open = Some((marker, count, info));
                start = next;
            }
        }
        offset = next;
    }
    if let Some((_, _, language)) = open {
        if streaming {
            let label = if language == "tsunagi-draw" {
                "Рисую…"
            } else if language.is_empty() || "tsunagi-draw".starts_with(language) {
                "Готовлю блок…"
            } else {
                "Пишу код…"
            };
            out.push(Block::Pending(label));
        } else {
            completed(&mut out, language, &text[start..]);
        }
    } else if !text[start..].trim().is_empty() {
        out.push(Block::Text(super::markdown::parse(
            text[start..].trim_matches('\n'),
        )));
    }
    out
}
pub(super) fn show(ui: &mut egui::Ui, block: &Block, key: egui::Id, open: bool) -> Option<bool> {
    let mut changed = None;
    match block {
        Block::Pending(label) => {
            ui.horizontal(|ui| {
                ui.add(egui::Spinner::new().size(13.));
                ui.weak(*label);
            });
        }
        Block::Figure(d) => d.show(ui),
        Block::Text(text) => {
            text.show(ui);
        }
        Block::Code { language, source } => {
            let title = match language.as_str() {
                "" => "Код".into(),
                "tsunagi-draw" => "Исходник рисунка".into(),
                name => format!("Код · {name}"),
            };
            ui.vertical(|ui| {
                ui.style_mut().animation_time = 0.11;
                let mut state = egui::collapsing_header::CollapsingState::load_with_default_open(
                    ui.ctx(),
                    key,
                    open,
                );
                state.set_open(open);
                ui.horizontal(|ui| {
                    let width = (ui.available_width() - 26. - ui.spacing().item_spacing.x).max(10.);
                    let (rect, r) =
                        ui.allocate_exact_size(egui::vec2(width, 28.), egui::Sense::click());
                    r.widget_info(|| {
                        egui::WidgetInfo::labeled(egui::WidgetType::Button, true, &title)
                    });
                    if r.clicked() {
                        state.toggle(ui);
                        changed = Some(state.is_open());
                    }
                    let v = ui.style().interact(&r);
                    ui.painter().rect(
                        rect,
                        4.,
                        v.weak_bg_fill,
                        v.bg_stroke,
                        egui::StrokeKind::Inside,
                    );
                    let openness = state.openness(ui.ctx());
                    let inset = openness * 8.;
                    let center = rect.left_center() + egui::vec2(12. + inset, 0.);
                    let rotation =
                        egui::emath::Rot2::from_angle(openness * std::f32::consts::FRAC_PI_2);
                    let points = [
                        egui::vec2(-2., -4.),
                        egui::vec2(2., 0.),
                        egui::vec2(-2., 4.),
                    ]
                    .map(|p| center + rotation * p);
                    ui.painter()
                        .add(egui::Shape::line(points.to_vec(), v.fg_stroke));
                    ui.painter()
                        .with_clip_rect(rect.intersect(ui.clip_rect()))
                        .text(
                            rect.left_center() + egui::vec2(24. + inset, 0.),
                            egui::Align2::LEFT_CENTER,
                            &title,
                            egui::TextStyle::Button.resolve(ui.style()),
                            v.text_color(),
                        );
                    copy_code(ui, key.with("copy"), source);
                });
                state.show_body_unindented(ui, |ui| super::highlight::show(ui, language, source));
            });
        }
    }
    changed
}
fn copy_code(ui: &mut egui::Ui, id: egui::Id, source: &str) {
    let (rect, response) = ui.allocate_exact_size(egui::vec2(24., 22.), egui::Sense::click());
    response.widget_info(|| {
        egui::WidgetInfo::labeled(egui::WidgetType::Button, ui.is_enabled(), "Копировать код")
    });
    let now = ui.input(|i| i.time);
    if response.clicked() {
        ui.ctx().copy_text(source.to_owned());
        ui.data_mut(|d| d.insert_temp(id, now));
    }
    let until = ui
        .data(|d| d.get_temp::<f64>(id))
        .map_or(0., |start| start + 0.65);
    let active = now < until;
    let bright = response.hovered() || response.has_focus();
    let opacity = ui
        .ctx()
        .animate_bool_with_time(id.with("hover"), bright, 0.08);
    let color = if active {
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_secs_f64(until - now));
        if ui.visuals().dark_mode {
            Color32::from_rgb(113, 211, 149)
        } else {
            Color32::from_rgb(38, 128, 70)
        }
    } else {
        ui.visuals()
            .text_color()
            .gamma_multiply(0.42 + 0.58 * opacity)
    };
    let icon = if active {
        egui_phosphor::regular::CHECK
    } else {
        egui_phosphor::regular::COPY
    };
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        icon,
        egui::FontId::proportional(15.),
        color,
    );
    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(if active {
            "Скопировано"
        } else {
            "Копировать код"
        });
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn copying_a_closed_block_keeps_it_closed_and_preserves_every_byte() {
        let ctx = egui::Context::default();
        ctx.set_fonts(crate::app_fonts());
        let code = "  value = 5  \n\n";
        let frame = |events| {
            ctx.run(
                egui::RawInput {
                    events,
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(440., 200.),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        show(
                            ui,
                            &Block::Code {
                                language: "custom".into(),
                                source: code.into(),
                            },
                            egui::Id::new(("first", 0)),
                            false,
                        );
                    });
                },
            )
        };
        let output = frame(vec![]);
        let pos = output
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == egui_phosphor::regular::COPY => {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            })
            .unwrap_or_default();
        assert!(pos.x > 360.);
        let mut copied = false;
        for pressed in [true, false] {
            let frame = frame(vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: Default::default(),
                },
            ]);
            copied |= frame
                .platform_output
                .commands
                .iter()
                .any(|c| matches!(c,egui::OutputCommand::CopyText(t) if t==code));
            assert!(
                !frame
                    .shapes
                    .iter()
                    .any(|s| matches!(&s.shape,egui::Shape::Text(t) if t.galley.text()==code))
            );
        }
        assert!(copied);
    }
    #[test]
    fn streamed_code_and_split_fences_keep_the_source_out_of_the_feed() {
        let reply = "Готовлю пример.\n~~~~rust\nlet token = \"~~~\";\n~~~~\nГотово.";
        for end in reply.char_indices().map(|(i, _)| i) {
            let prefix = &reply[..end];
            assert!(!blocks(prefix, true).iter().any(
                |b| matches!(b, Block::Text(t) if t.text.contains('~')||t.text.contains("token"))
            ));
        }
        assert!(
            matches!(blocks(reply,false).as_slice(), [Block::Text(_),Block::Code {language,source},Block::Text(_)] if language=="rust" && source.contains("token"))
        );
        assert!(matches!(
            blocks("Пример `x`.", true).as_slice(),
            [Block::Text(_)]
        ));
    }
    #[test]
    fn streaming_drawings_reserve_space_until_the_geometry_arrives() {
        let unfinished = "```tsunagi-draw\n{";
        assert!(matches!(
            blocks(unfinished, true).as_slice(),
            [Block::Pending("Рисую…")]
        ));
        assert!(matches!(
            blocks(unfinished, false).as_slice(),
            [Block::Code { .. }]
        ));
    }
    #[test]
    fn drawing_is_inline_and_invalid_coordinates_fall_back_to_text() {
        let text = "Before\n```tsunagi-draw\n{\"width\":100,\"height\":50,\"shapes\":[{\"type\":\"line\",\"points\":[[0,1],[5,4]]}]}\n```\nAfter";
        assert!(matches!(
            &blocks(text, false)[..],
            [Block::Text(_), Block::Figure(_), Block::Text(_)]
        ));
        assert!(matches!(
            &blocks(&text.replace("[0,1]", "[90000,1]"), false)[..],
            [Block::Text(_), Block::Code { .. }, Block::Text(_)]
        ));
    }
}
