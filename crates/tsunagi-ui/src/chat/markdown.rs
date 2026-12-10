use egui::{FontFamily, FontId, Stroke, Style, TextFormat, text::LayoutJob};
use pulldown_cmark::{Event, Options, Parser, Tag, TagEnd};
use std::ops::Range;

#[derive(Default, Clone, Copy)]
struct Face {
    bold: bool,
    italic: bool,
    strike: bool,
    quote: bool,
    code: bool,
    heading: u8,
    link: Option<usize>,
}

#[derive(Default)]
pub(super) struct Body {
    pub text: String,
    spans: Vec<(Range<usize>, Face)>,
    links: Vec<String>,
}

impl Body {
    fn push(&mut self, text: &str, face: Face) {
        let start = self.text.len();
        self.text.push_str(text);
        self.spans.push((start..self.text.len(), face));
    }

    pub fn layout(&self, style: &Style) -> LayoutJob {
        let mut job = LayoutJob::default();
        let base = egui::TextStyle::Body.resolve(style).size.max(16.);
        for (range, face) in &self.spans {
            let family = if face.code {
                FontFamily::Monospace
            } else if face.bold || face.heading > 0 {
                FontFamily::Name("Bold".into())
            } else {
                FontFamily::Proportional
            };
            let ink = if face.link.is_some() {
                style.visuals.hyperlink_color
            } else if face.quote {
                style.visuals.weak_text_color()
            } else {
                style.visuals.strong_text_color()
            };
            let size = match face.heading {
                1 => base * 1.45,
                2 => base * 1.28,
                3.. => base * 1.12,
                _ => base,
            };
            job.append(
                &self.text[range.clone()],
                0.,
                TextFormat {
                    font_id: FontId::new(size, family),
                    color: ink,
                    italics: face.italic,
                    strikethrough: if face.strike {
                        Stroke::new(1_f32, ink)
                    } else {
                        Stroke::NONE
                    },
                    underline: if face.link.is_some() {
                        Stroke::new(1_f32, ink)
                    } else {
                        Stroke::NONE
                    },
                    background: if face.code {
                        style.visuals.code_bg_color
                    } else {
                        egui::Color32::TRANSPARENT
                    },
                    ..Default::default()
                },
            );
        }
        job
    }

    pub fn show(&self, ui: &mut egui::Ui) {
        let mut job = self.layout(ui.style());
        job.wrap.max_width = ui.available_width();
        let galley = ui.fonts(|f| f.layout_job(job));
        let mut label = egui::Label::new(galley.clone()).wrap().selectable(true);
        if !self.links.is_empty() {
            label = label.sense(egui::Sense::click());
        }
        let r = ui.add(label);
        if r.clicked()
            && let Some(pos) = r.interact_pointer_pos()
        {
            let index = galley.cursor_from_pos(pos - r.rect.min).ccursor.index;
            if let Some((byte, _)) = self.text.char_indices().nth(index)
                && let Some(link) = self
                    .spans
                    .iter()
                    .find(|(range, _)| range.contains(&byte))
                    .and_then(|(_, face)| face.link)
            {
                ui.ctx().open_url(egui::OpenUrl::new_tab(&self.links[link]));
            }
        }
    }
}

pub(super) fn parse(text: &str) -> Body {
    let mut body = Body::default();
    let mut face = Face::default();
    let mut parents = Vec::new();
    let mut lists = Vec::new();
    let mut breaks = 0;
    for event in Parser::new_ext(
        text,
        Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TASKLISTS,
    ) {
        if breaks > 0
            && !body.text.is_empty()
            && matches!(
                event,
                Event::Start(_)
                    | Event::Text(_)
                    | Event::Code(_)
                    | Event::Rule
                    | Event::InlineHtml(_)
            )
        {
            body.push(if breaks > 1 { "\n\n" } else { "\n" }, Face::default());
            breaks = 0;
        }
        match event {
            Event::Start(tag) => {
                parents.push(face);
                match tag {
                    Tag::Strong => face.bold = true,
                    Tag::Emphasis => face.italic = true,
                    Tag::Strikethrough => face.strike = true,
                    Tag::Heading { level, .. } => face.heading = level as u8,
                    Tag::BlockQuote(_) => {
                        face.quote = true;
                        body.push("│ ", face);
                    }
                    Tag::Link { dest_url, .. }
                        if dest_url.starts_with("https://") || dest_url.starts_with("http://") =>
                    {
                        face.link = Some(body.links.len());
                        body.links.push(dest_url.into_string());
                    }
                    Tag::List(start) => {
                        if !lists.is_empty() && !body.text.ends_with('\n') {
                            breaks = 1;
                        }
                        lists.push(start);
                    }
                    Tag::Item => {
                        body.push(&"  ".repeat(lists.len().saturating_sub(1).min(12)), face);
                        if let Some(Some(n)) = lists.last_mut() {
                            body.push(&format!("{n}. "), face);
                            *n = n.saturating_add(1);
                        } else {
                            body.push("• ", face);
                        }
                    }
                    Tag::CodeBlock(_) => face.code = true,
                    _ => {}
                }
            }
            Event::End(tag) => {
                face = parents.pop().unwrap_or_default();
                match tag {
                    TagEnd::List(_) => {
                        lists.pop();
                        breaks = if lists.is_empty() { 2 } else { 1 };
                    }
                    TagEnd::Item => breaks = 1,
                    TagEnd::Paragraph
                    | TagEnd::Heading(_)
                    | TagEnd::BlockQuote(_)
                    | TagEnd::CodeBlock => breaks = 2,
                    _ => {}
                }
            }
            Event::Text(t) | Event::Html(t) | Event::InlineHtml(t) => body.push(&t, face),
            Event::Code(t) => body.push(&t, Face { code: true, ..face }),
            Event::SoftBreak | Event::HardBreak => body.push("\n", face),
            Event::TaskListMarker(done) => body.push(if done { "☑ " } else { "☐ " }, face),
            Event::Rule => {
                body.push("────────", face);
                breaks = 2;
            }
            _ => {}
        }
    }
    body
}
