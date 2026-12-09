//! One-row profile selector for the desktop device header.
use crate::agent::Snapshot;
use eframe::egui;
use egui_phosphor::regular as icon;
use tsunagi::identity::ProfileAction;
#[cfg(test)]
#[path = "profiles/group_tests.rs"]
mod tests;

pub(crate) fn selector(
    ui: &mut egui::Ui,
    snapshot: &Snapshot,
    mut on_group: impl FnMut(tsunagi::identity::GroupAction),
) -> Option<ProfileAction> {
    let Some(Ok(profiles)) = &snapshot.profiles else {
        let detail = snapshot.profiles.as_ref().and_then(|r| r.as_ref().err());
        ui.add_enabled(
            false,
            egui::Button::new(format!("{} Profiles", icon::USER_CIRCLE)).small(),
        )
        .on_disabled_hover_text(detail.map_or("Reading profiles…".into(), |e| {
            format!("Profiles unavailable from this agent: {e}")
        }));
        return None;
    };
    let active = profiles.entries.iter().find(|p| p.id == profiles.active)?;
    let mut name: String = active.name.chars().take(12).collect();
    if name.len() < active.name.len() {
        name.push('…');
    }
    let mut action = None;
    ui.add_enabled_ui(!snapshot.busy, |ui| {
        let popup = ui.make_persistent_id("active-profile");
        let button = ui
            .small_button(format!("{} {name} {}", icon::USER_CIRCLE, icon::CARET_DOWN))
            .on_hover_text(format!("Switch profile · {}\n{}", active.name, active.id));
        if button.clicked() {
            ui.memory_mut(|m| m.toggle_popup(popup));
        }
        egui::popup::popup_above_or_below_widget(
            ui,
            popup,
            &button,
            egui::AboveOrBelow::Below,
            egui::popup::PopupCloseBehavior::CloseOnClickOutside,
            |ui| {
                // Give the scroll area room to grow when a pairing choice or
                // confirmation appears beneath the existing rows.
                ui.set_width(230.);
                ui.set_max_height(400.);
                egui::ScrollArea::vertical()
                    .max_height(400.)
                    .show(ui, |ui| {
                        let delete_id = ui.make_persistent_id("delete-profile");
                        let mut deleting = ui
                            .data_mut(|d| d.get_temp::<tsunagi::iroh_types::EndpointId>(delete_id));
                        for profile in &profiles.entries {
                            let selected = active.id == profile.id;
                            ui.horizontal(|ui| {
                                let width = (ui.available_width() - 30.).max(40.);
                                if ui
                                    .add_sized(
                                        [width, ui.spacing().interact_size.y],
                                        egui::Button::new(&profile.name)
                                            .selected(selected)
                                            .frame(false)
                                            .truncate(),
                                    )
                                    .on_hover_text(format!("{}\n{}", profile.name, profile.id))
                                    .clicked()
                                {
                                    if !selected {
                                        action = Some(ProfileAction::Select(profile.id));
                                    }
                                    ui.memory_mut(|m| m.close_popup());
                                }
                                if ui
                                    .add_enabled(
                                        profiles.entries.len() > 1,
                                        egui::Button::new(icon::TRASH).small(),
                                    )
                                    .on_hover_text("Delete profile from paired devices")
                                    .on_disabled_hover_text("Create another profile first")
                                    .clicked()
                                {
                                    deleting = Some(profile.id);
                                }
                            });
                            if deleting == Some(profile.id) {
                                ui.small(format!(
                                    "Delete {} and its network settings from all paired devices?",
                                    profile.name
                                ));
                                ui.small("Devices using this profile will switch to another.");
                                ui.horizontal(|ui| {
                                    if ui.small_button("Delete profile").clicked() {
                                        action = Some(ProfileAction::Delete(profile.id));
                                        deleting = None;
                                        ui.memory_mut(|m| m.close_popup());
                                    }
                                    if ui.small_button("Cancel").clicked() {
                                        deleting = None;
                                    }
                                });
                            }
                        }
                        ui.data_mut(|d| match deleting {
                            Some(id) => d.insert_temp(delete_id, id),
                            None => {
                                d.remove::<tsunagi::iroh_types::EndpointId>(delete_id);
                            }
                        });
                        ui.separator();
                        let draft_id = ui.make_persistent_id("new-profile-name");
                        let mut draft = ui
                            .data_mut(|d| d.get_temp::<String>(draft_id))
                            .unwrap_or_default();
                        ui.horizontal(|ui| {
                            let field = ui.add(
                                egui::TextEdit::singleline(&mut draft)
                                    .hint_text("New profile…")
                                    .desired_width(115.)
                                    .char_limit(96),
                            );
                            let create = ui
                                .add_enabled(
                                    !draft.trim().is_empty(),
                                    egui::Button::new(icon::PLUS),
                                )
                                .on_hover_text("Create and switch to this profile")
                                .clicked();
                            if !draft.trim().is_empty()
                                && (create
                                    || (field.lost_focus()
                                        && ui.input(|i| i.key_pressed(egui::Key::Enter))))
                            {
                                action = Some(ProfileAction::Create(draft.trim().to_owned()));
                                draft.clear();
                                ui.memory_mut(|m| m.close_popup());
                            }
                        });
                        ui.data_mut(|d| d.insert_temp(draft_id, draft));
                        ui.separator();
                        if let Some(Ok(group)) = &snapshot.group {
                            let id = ui.make_persistent_id("my-devices");
                            let mut menu = ui
                                .data_mut(|d| d.get_temp::<tsunagi_ui::pairing::GroupMenu>(id))
                                .unwrap_or_default();
                            if let Some(action) = menu.contents(ui, group) {
                                on_group(action);
                            }
                            ui.data_mut(|d| d.insert_temp(id, menu));
                        } else {
                            ui.add_enabled(false, egui::Label::new("My devices"))
                                .on_disabled_hover_text(
                                    "Update the agent to manage paired devices.",
                                );
                        }
                    });
            },
        );
    });
    action
}
