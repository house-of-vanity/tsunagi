//! Airs contributes a catalog tile, endpoint settings and the chat.
use tsunagi_ui_kit::deck::{PluginUi, Screen, Tiles};
/// Display name and global toolbar contributions.
pub const MANIFEST: tsunagi_ui_kit::deck::Manifest = tsunagi_ui_kit::deck::Manifest {
    id: "airs",
    name: "Airs",
    description: "Chat with models served by your devices or shared with you.",
    tools: &[],
};
/// Owned endpoints remain configurable offline. Shared chat needs an online text route.
pub fn chat_available(view: &tsunagi_ai::Snapshot) -> bool {
    !view.mine.is_empty()
        || view
            .rows
            .iter()
            .any(|r| r.online && r.models.iter().any(|m| m.kind == "llm"))
}
/// Live catalog and a platform adapter for the chat and management gateway.
pub struct Panel<'a> {
    /// Current endpoint snapshot.
    pub view: Option<&'a tsunagi_ai::Snapshot>,
    /// Reason chat cannot open.
    pub unavailable: Option<&'a str>,
    /// Local gateway error while loading the catalog.
    pub error: Option<&'a str>,
    /// Draw the shared chat or endpoint editor with this platform's gateway.
    pub draw: &'a mut dyn FnMut(&egui::Context, &Screen) -> bool,
}
impl PluginUi for Panel<'_> {
    fn id(&self) -> &'static str {
        MANIFEST.id
    }
    fn home(&mut self, tiles: &mut Tiles<'_>) {
        let open = tiles.tile("catalog", |ui| {
            let mut action = None;
            ui.horizontal(|ui| {
                ui.strong("Airs");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add_enabled(self.unavailable.is_none(), egui::Button::new("Open Airs"))
                        .on_disabled_hover_text(self.unavailable.unwrap_or_default())
                        .clicked()
                    {
                        action = Some(Screen::new("chat", "", "Airs", [740., 510.]));
                    }
                    if ui.button("Endpoints").clicked() {
                        action = Some(Screen::new("endpoints", "", "AI endpoints", [710., 380.]));
                    }
                });
            });
            if let Some(error) = self.error {
                ui.add(egui::Label::new(error).truncate())
                    .on_hover_text(error);
            } else if let Some(view) = self.view {
                crate::ai::model_summary(ui, view);
            } else {
                ui.weak("Loading models…");
            }
            action
        });
        if let Some(screen) = open {
            tiles.open(screen);
        }
    }
    fn screen(&mut self, ctx: &egui::Context, screen: &Screen) -> bool {
        (self.draw)(ctx, screen)
    }
}
