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
                ui.image((t.id(), egui::Vec2::splat(size)))
                    .on_hover_text(name(key));
                return;
            }
            icon::PLUG
        }
        None => icon::PLUG,
    };
    ui.label(egui::RichText::new(glyph).size(size))
        .on_hover_text(name(key));
}
