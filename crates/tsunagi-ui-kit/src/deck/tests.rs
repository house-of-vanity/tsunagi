use super::*;

struct Photos(usize);
impl PluginUi for Photos {
    fn id(&self) -> &'static str {
        "photos"
    }
    fn home(&mut self, tiles: &mut Tiles<'_>) {
        tiles.tile("timeline", |ui| ui.label("Photos"));
    }
    fn screen(&mut self, ctx: &egui::Context, screen: &Screen) -> bool {
        self.0 += 1;
        egui::CentralPanel::default().show(ctx, |ui| ui.label(&screen.title));
        true
    }
}

#[test]
fn screens_are_namespaced_deduplicated_and_removed_on_disable() {
    let ctx = egui::Context::default();
    let mut deck = Deck::default();
    let mut photos = Photos(0);
    for _ in 0..2 {
        deck.open(
            "photos",
            Screen::new("timeline", "nas", "Timeline", [600., 400.]),
        );
    }
    deck.open(
        "other",
        Screen::new("timeline", "nas", "Other", [300., 200.]),
    );
    assert_eq!(deck.open.len(), 2);
    let _ = ctx.run(Default::default(), |ctx| {
        deck.windows(ctx, true, &mut [&mut photos]);
    });
    assert_eq!(photos.0, 1);
    assert_eq!(deck.open.len(), 1);
    let _ = ctx.run(Default::default(), |ctx| deck.windows(ctx, true, &mut []));
    assert!(deck.open.is_empty());
}
