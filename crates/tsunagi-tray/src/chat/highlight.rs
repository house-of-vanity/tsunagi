use eframe::egui::{self, Color32, FontId, TextFormat};
use egui::text::LayoutJob;

#[derive(Clone, Copy, PartialEq)]
enum Ink {
    Plain,
    Keyword,
    String,
    Number,
    Comment,
    Operator,
}

fn keyword(word: &str) -> bool {
    matches!(
        word,
        "and"
            | "as"
            | "async"
            | "await"
            | "break"
            | "case"
            | "catch"
            | "class"
            | "const"
            | "continue"
            | "def"
            | "do"
            | "else"
            | "enum"
            | "export"
            | "false"
            | "False"
            | "fn"
            | "for"
            | "from"
            | "func"
            | "function"
            | "if"
            | "impl"
            | "import"
            | "in"
            | "let"
            | "local"
            | "match"
            | "mut"
            | "new"
            | "nil"
            | "None"
            | "not"
            | "null"
            | "or"
            | "package"
            | "pub"
            | "public"
            | "return"
            | "self"
            | "static"
            | "struct"
            | "switch"
            | "throw"
            | "trait"
            | "true"
            | "True"
            | "try"
            | "type"
            | "use"
            | "var"
            | "void"
            | "while"
            | "yield"
            | "SELECT"
            | "FROM"
            | "WHERE"
            | "JOIN"
            | "ORDER"
            | "BY"
            | "AS"
            | "GROUP"
            | "INSERT"
            | "UPDATE"
            | "DELETE"
    )
}

fn quoted(source: &str, quote: char) -> usize {
    let mut escaped = false;
    for (offset, c) in source.char_indices().skip(1) {
        if !escaped && c == quote {
            return offset + c.len_utf8();
        }
        escaped = !escaped && c == '\\';
    }
    source.len()
}

fn token(source: &str, language: &str) -> (usize, Ink) {
    let Some(c) = source.chars().next() else {
        return (0, Ink::Plain);
    };
    let hash = matches!(
        language,
        "python"
            | "py"
            | "sh"
            | "bash"
            | "zsh"
            | "ruby"
            | "rb"
            | "yaml"
            | "yml"
            | "toml"
            | "r"
            | "powershell"
            | "ps1"
            | "perl"
    );
    let dash = matches!(language, "sql" | "lua" | "haskell" | "hs");
    if source.starts_with("//") || (hash && c == '#') || (dash && source.starts_with("--")) {
        return (source.find('\n').unwrap_or(source.len()), Ink::Comment);
    }
    if let Some(after) = source.strip_prefix("/*") {
        return (
            after.find("*/").map_or(source.len(), |i| i + 4),
            Ink::Comment,
        );
    }
    if matches!(c, '"' | '\'' | '`') {
        return (quoted(source, c), Ink::String);
    }
    if c.is_ascii_digit() {
        let len = source
            .bytes()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_'))
            .count();
        return (len, Ink::Number);
    }
    if c.is_alphabetic() || c == '_' {
        let len = source
            .find(|c: char| !c.is_alphanumeric() && c != '_')
            .unwrap_or(source.len());
        return (
            len,
            if keyword(&source[..len]) {
                Ink::Keyword
            } else {
                Ink::Plain
            },
        );
    }
    if c.is_whitespace() {
        return (
            source
                .find(|c: char| !c.is_whitespace())
                .unwrap_or(source.len()),
            Ink::Plain,
        );
    }
    (
        c.len_utf8(),
        if c.is_ascii_punctuation() {
            Ink::Operator
        } else {
            Ink::Plain
        },
    )
}

fn highlight(language: &str, source: &str, dark: bool, plain: Color32, size: f32) -> LayoutJob {
    let palette = if dark {
        [
            [193, 161, 250],
            [154, 202, 153],
            [232, 186, 126],
            [148, 159, 165],
            [142, 188, 234],
        ]
    } else {
        [
            [100, 55, 152],
            [42, 104, 64],
            [137, 76, 15],
            [90, 99, 104],
            [42, 93, 145],
        ]
    };
    let font = FontId::monospace(size);
    let language = language.to_ascii_lowercase();
    let mut job = LayoutJob {
        text: source.into(),
        ..Default::default()
    };
    let mut pos = 0;
    while pos < source.len() {
        let (len, ink) = if job.sections.len() >= 8192 {
            (source.len() - pos, Ink::Plain)
        } else {
            token(&source[pos..], &language)
        };
        let color = match ink {
            Ink::Plain => plain,
            other => {
                let [r, g, b] = palette[other as usize - 1];
                Color32::from_rgb(r, g, b)
            }
        };
        let end = pos + len;
        if let Some(last) = job.sections.last_mut()
            && last.format.color == color
        {
            last.byte_range.end = end;
        } else {
            job.sections.push(egui::text::LayoutSection {
                leading_space: 0.,
                byte_range: pos..end,
                format: TextFormat::simple(font.clone(), color),
            });
        }
        pos = end;
    }
    job
}

#[derive(Default)]
struct Highlighter;
type Key<'a> = (&'a str, &'a str, bool, Color32, u32);
impl egui::cache::ComputerMut<Key<'_>, LayoutJob> for Highlighter {
    fn compute(&mut self, (language, source, dark, plain, size): Key<'_>) -> LayoutJob {
        highlight(language, source, dark, plain, f32::from_bits(size))
    }
}
pub(super) fn show(ui: &mut egui::Ui, language: &str, source: &str) {
    // The last newline separates the content from its closing fence.
    let display = source
        .strip_suffix("\r\n")
        .or_else(|| source.strip_suffix('\n'))
        .unwrap_or(source);
    let key = (
        language,
        display,
        ui.visuals().dark_mode,
        ui.visuals().text_color(),
        egui::TextStyle::Monospace
            .resolve(ui.style())
            .size
            .max(14.)
            .to_bits(),
    );
    let mut job = ui.ctx().memory_mut(|m| {
        m.caches
            .cache::<egui::cache::FrameCache<LayoutJob, Highlighter>>()
            .get(key)
    });
    let font = FontId::monospace(11.5);
    let count = display.bytes().filter(|b| *b == b'\n').count() + 1;
    let gutter = ui.fonts(|f| f.glyph_width(&font, '0')) * (count.ilog10() + 1) as f32 + 5.;
    let gap = 9.;
    job.wrap.max_width = (ui.available_width() - gutter - gap).max(12.);
    let galley = ui.painter().layout_job(job);
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = gap;
        let (rect, _) =
            ui.allocate_exact_size(egui::vec2(gutter, galley.size().y), egui::Sense::hover());
        let muted = ui.visuals().text_color().gamma_multiply(0.55);
        let mut first = true;
        let mut number = 0;
        for row in &galley.rows {
            if first {
                number += 1;
                let center = egui::pos2(rect.right(), rect.top() + row.rect.center().y);
                if center.y >= ui.clip_rect().top() - font.size
                    && center.y <= ui.clip_rect().bottom() + font.size
                {
                    ui.painter().text(
                        center,
                        egui::Align2::RIGHT_CENTER,
                        number,
                        font.clone(),
                        muted,
                    );
                }
            }
            first = row.ends_with_newline;
        }
        ui.add(egui::Label::new(galley).selectable(true));
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gutter_counts_source_lines_and_skips_continuations() {
        let ctx = egui::Context::default();
        let source = "a long expression that wraps several times\n\nreturn 42\n";
        let frame = ctx.run(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(136., 400.),
                )),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.set_width(120.);
                    show(ui, "python", source);
                });
            },
        );
        let mut labels = std::collections::BTreeMap::new();
        for shape in frame.shapes {
            if let egui::Shape::Text(t) = shape.shape
                && let Ok(n) = t.galley.text().parse::<usize>()
            {
                labels.insert(n, t.visual_bounding_rect().center().y);
            }
        }
        assert_eq!(labels.len(), 3);
        assert!(
            labels[&2] - labels[&1] > 1.5 * (labels[&3] - labels[&2]),
            "{labels:?}"
        );
    }
    #[test]
    fn comments_and_strings_keep_their_contents_and_unknown_languages_stay_readable() {
        for (lang, source, expected) in [
            (
                "python",
                "значение = \"# text\" # заметка\nreturn 42",
                "# заметка",
            ),
            (
                "rust",
                "let x = \"// text\"; /* заметка */",
                "/* заметка */",
            ),
            ("sql", "SELECT 12 -- заметка\n", "-- заметка"),
            ("unlisted", "λ + 4 \"Hello\"", "\"Hello\""),
        ] {
            let job = highlight(lang, source, true, Color32::WHITE, 13.);
            assert_eq!(job.text, source);
            assert!(
                job.sections
                    .iter()
                    .any(|s| &source[s.byte_range.clone()] == expected
                        && s.format.color != Color32::WHITE)
            );
        }
    }
}
