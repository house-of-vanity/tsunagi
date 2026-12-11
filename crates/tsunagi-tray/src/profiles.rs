//! Profile switcher and device pairing in the desktop header.
use crate::agent::Snapshot;
use eframe::egui;
use egui_phosphor::regular as icon;
use tsunagi::identity::{ProfileAction, Profiles};
use tsunagi::iroh_types::EndpointId;
use tsunagi_ui::pairing::GroupMenu;
use tsunagi_ui::widgets::{hint, menu_icon, menu_row, row_start};
#[cfg(test)]
#[path = "profiles/group_tests.rs"]
mod tests;

#[derive(Clone, Default)]
struct Menu {
    adding: Option<String>,
    focus_name: bool,
    deleting: Option<EndpointId>,
    devices: GroupMenu,
    rename: tsunagi_ui::profiles::Rename,
}

impl Menu {
    fn profiles(&mut self, ui: &mut egui::Ui, profiles: &Profiles) -> Option<ProfileAction> {
        let mut action = None;
        menu_row(ui, |ui| {
            if let Some(draft) = &mut self.adding {
                let cancel = menu_icon(ui, icon::X, "Cancel new profile").clicked();
                let mut save = ui
                    .add_enabled_ui(!draft.trim().is_empty(), |ui| {
                        menu_icon(ui, icon::CHECK, "Create and switch to this profile")
                    })
                    .inner
                    .clicked();
                row_start(ui, |ui| {
                    let field = ui.add(
                        egui::TextEdit::singleline(draft)
                            .hint_text("New profile…")
                            .desired_width(ui.available_width())
                            .char_limit(96),
                    );
                    if std::mem::take(&mut self.focus_name) {
                        field.request_focus();
                    }
                    save |= field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                });
                if !cancel && save && !draft.trim().is_empty() {
                    action = Some(ProfileAction::Create(draft.trim().to_owned()));
                }
                if cancel || action.is_some() {
                    self.adding = None;
                }
            } else {
                if menu_icon(ui, icon::PLUS, "New profile").clicked() {
                    self.adding = Some(String::new());
                    self.focus_name = true;
                    self.deleting = None;
                }
                row_start(ui, |ui| {
                    ui.weak(icon::USER_CIRCLE);
                    ui.strong("Profiles");
                });
            }
        });
        let height = ui.spacing().interact_size.y;
        let gap = ui.spacing().item_spacing.y;
        egui::ScrollArea::vertical()
            .id_salt("profiles-list")
            .max_height(3. * height + 2. * gap)
            .min_scrolled_height(height)
            .show(ui, |ui| {
                for profile in &profiles.entries {
                    ui.push_id(profile.id, |ui| {
                        menu_row(ui, |ui| {
                            if let Some(selected) = self.profile_row(ui, profiles, profile) {
                                action = Some(selected);
                            }
                        });
                    });
                }
            });
        action
    }

    fn profile_row(
        &mut self,
        ui: &mut egui::Ui,
        profiles: &Profiles,
        profile: &tsunagi::identity::ProfileInfo,
    ) -> Option<ProfileAction> {
        let detail = format!("{}\n{}", profile.name, profile.id);
        let mut action = None;
        if self.deleting == Some(profile.id) && profiles.entries.len() > 1 {
            if menu_icon(ui, icon::X, "Cancel deletion").clicked() {
                self.deleting = None;
            }
            let confirm = ui.small_button(
                egui::RichText::new("Delete for all").color(ui.visuals().error_fg_color),
            );
            if hint(confirm, "Delete this profile and its network settings from all paired devices. Devices using it switch to another profile.").clicked() {
                action = Some(ProfileAction::Delete(profile.id));
                self.deleting = None;
            }
            row_start(ui, |ui| {
                ui.weak(icon::TRASH);
                hint(ui.add(egui::Label::new(&profile.name).truncate()), &detail);
            });
        } else {
            let (editing, renamed) = self.rename.row(ui, profile);
            if editing {
                return renamed;
            }
            if profiles.entries.len() > 1
                && menu_icon(ui, icon::TRASH, "Delete profile from paired devices").clicked()
            {
                self.deleting = Some(profile.id);
                self.adding = None;
            }
            let selected = profile.id == profiles.active;
            row_start(ui, |ui| {
                let choice = tsunagi_ui::widgets::menu_choice(ui, &profile.name, selected);
                if hint(choice, &detail).clicked() {
                    if !selected {
                        action = Some(ProfileAction::Select(profile.id));
                    }
                    ui.memory_mut(|m| m.close_popup());
                }
            });
        }
        action
    }
}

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
        let state = popup.with("menu");
        let button = ui
            .small_button(format!("{} {name} {}", icon::USER_CIRCLE, icon::CARET_DOWN))
            .on_hover_text(format!("Switch profile · {}\n{}", active.name, active.id));
        if button.clicked() {
            ui.data_mut(|d| d.remove::<Menu>(state));
            ui.memory_mut(|m| m.toggle_popup(popup));
        }
        egui::popup::popup_above_or_below_widget(
            ui,
            popup,
            &button,
            egui::AboveOrBelow::Below,
            egui::popup::PopupCloseBehavior::CloseOnClickOutside,
            |ui| {
                ui.set_width((ui.ctx().screen_rect().width() - 24.).clamp(120., 248.));
                ui.set_max_height(320.);
                ui.spacing_mut().interact_size.y = 21.;
                ui.spacing_mut().item_spacing = egui::vec2(4., 2.);
                let mut menu = ui
                    .data_mut(|d| d.get_temp::<Menu>(state))
                    .unwrap_or_default();
                action = menu.profiles(ui, profiles);
                ui.separator();
                if let Some(Ok(group)) = &snapshot.group {
                    if let Some(a) = menu.devices.contents(ui, group) {
                        on_group(a);
                    }
                } else {
                    ui.add_enabled(false, egui::Label::new("My devices"))
                        .on_disabled_hover_text("Update the agent to manage paired devices.");
                }
                if action.is_some() {
                    ui.memory_mut(|m| m.close_popup());
                }
                ui.data_mut(|d| d.insert_temp(state, menu));
            },
        );
    });
    action
}
