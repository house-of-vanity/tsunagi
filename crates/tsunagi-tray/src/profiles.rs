//! Device identity and pairing controls for the desktop header.
use crate::agent::Snapshot;
use eframe::egui;
use tsunagi_ui::pairing::GroupMenu;

#[cfg(test)]
#[path = "profiles/group_tests.rs"]
mod tests;

pub(crate) fn devices(
    ui: &mut egui::Ui,
    snapshot: &Snapshot,
    mut change: impl FnMut(tsunagi::identity::GroupAction),
) {
    let group = snapshot.group.as_ref().and_then(|r| r.as_ref().ok());
    ui.add_enabled_ui(group.is_some() && !snapshot.busy, |ui| {
        ui.menu_button("My devices", |ui| {
            let Some(group) = group else { return };
            ui.set_width((ui.ctx().screen_rect().width() - 24.).clamp(160., 280.));
            if !group.identity.is_empty() {
                ui.weak(format!(
                    "Identity  {}",
                    group.identity.chars().take(12).collect::<String>()
                ))
                .on_hover_text(&group.identity);
            }
            let id = ui.make_persistent_id("paired devices");
            let mut menu = ui
                .data_mut(|d| d.get_temp::<GroupMenu>(id))
                .unwrap_or_default();
            if let Some(action) = menu.contents(ui, group) {
                change(action);
            }
            ui.data_mut(|d| d.insert_temp(id, menu));
        });
    });
}
