use egui_phosphor::regular as icon;
enum Artwork {
    Glyph(&'static str),
    Png(&'static [u8]),
}
struct Provider {
    key: &'static str,
    name: &'static str,
    art: Artwork,
}
const PROVIDERS: &[Provider] = &[
    Provider {
        key: "codex",
        name: "Codex CLI",
        art: Artwork::Png(include_bytes!("../../assets/providers/codex.png")),
    },
    Provider {
        key: "claude",
        name: "Claude Code",
        art: Artwork::Png(include_bytes!("../../assets/providers/claude.png")),
    },
    Provider {
        key: "http",
        name: "HTTP API",
        art: Artwork::Glyph(icon::HARD_DRIVES),
    },
    Provider {
        key: "cli",
        name: "CLI",
        art: Artwork::Glyph(icon::TERMINAL_WINDOW),
    },
];
fn provider(key: &str) -> Option<&'static Provider> {
    PROVIDERS.iter().find(|p| p.key == key)
}
pub(super) fn name(key: &str) -> &str {
    provider(key).map_or("ИИ", |p| p.name)
}
/// Paint provider artwork at the requested logical size.
pub fn show(ui: &mut egui::Ui, key: &str, size: f32) {
    let (rect, response) = ui.allocate_exact_size(egui::Vec2::splat(size), egui::Sense::hover());
    paint(ui, key, rect);
    response.on_hover_text(name(key));
}

pub(super) fn paint(ui: &egui::Ui, key: &str, rect: egui::Rect) {
    let glyph = match provider(key).map(|p| &p.art) {
        Some(Artwork::Glyph(icon)) => *icon,
        Some(Artwork::Png(bytes)) => {
            let id = egui::Id::new(("provider-art", key));
            let handle = ui.ctx().data_mut(|d| d.get_temp::<egui::TextureHandle>(id));
            let handle = handle.or_else(|| {
                let bmp = image::load_from_memory(bytes).ok()?.into_rgba8();
                let img = egui::ColorImage::from_rgba_unmultiplied(
                    [bmp.width() as usize, bmp.height() as usize],
                    bmp.as_raw(),
                );
                let t = ui
                    .ctx()
                    .load_texture(key, img, egui::TextureOptions::LINEAR);
                ui.ctx().data_mut(|d| d.insert_temp(id, t.clone()));
                Some(t)
            });
            if let Some(t) = handle {
                ui.painter().image(
                    t.id(),
                    rect,
                    egui::Rect::from_min_max(egui::Pos2::ZERO, egui::pos2(1., 1.)),
                    egui::Color32::WHITE,
                );
                return;
            }
            icon::PLUG
        }
        None => icon::PLUG,
    };
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        glyph,
        egui::FontId::proportional(rect.height()),
        ui.visuals().text_color(),
    );
}
