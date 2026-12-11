//! Inline profile naming shared by desktop, Android and Airs.
use tsunagi::identity::{ProfileAction, ProfileInfo};

/// A transient name draft; renaming never changes profile identity or selection.
#[derive(Clone, Default)]
pub struct Rename {
    draft: Option<(tsunagi::iroh_types::EndpointId, String)>,
    focus: bool,
}

/// Inline profile actions, including explicit confirmation of group-wide deletion.
#[derive(Clone, Default)]
pub struct Actions {
    rename: Rename,
    deleting: Option<tsunagi::iroh_types::EndpointId>,
}
impl Actions {
    /// Returns whether the row's label was drawn and an optional management action.
    pub fn row(
        &mut self,
        ui: &mut egui::Ui,
        profile: &ProfileInfo,
        can_delete: bool,
    ) -> (bool, Option<ProfileAction>) {
        use crate::widgets::{menu_icon, row_start};
        use egui_phosphor::regular as icon;
        if self.deleting == Some(profile.id) {
            if !can_delete {
                self.deleting = None;
            } else {
                let cancel = menu_icon(ui, icon::X, "Cancel deletion").clicked()
                    || ui.input(|i| i.key_pressed(egui::Key::Escape));
                let confirm = ui.button(egui::RichText::new("Delete for all").color(ui.visuals().error_fg_color))
                    .on_hover_text("Delete this profile and its data from paired devices. Devices using it switch to another profile.").clicked();
                row_start(ui, |ui| {
                    ui.add(egui::Label::new(&profile.name).truncate());
                });
                if cancel || confirm {
                    self.deleting = None;
                }
                return (
                    true,
                    (confirm && !cancel).then_some(ProfileAction::Delete(profile.id)),
                );
            }
        }
        let result = self.rename.row(ui, profile);
        if result.0 {
            return result;
        }
        if ui
            .add_enabled_ui(can_delete, |ui| {
                menu_icon(ui, icon::TRASH, "Delete profile from paired devices")
            })
            .inner
            .on_disabled_hover_text("Create another profile before deleting your last one")
            .clicked()
        {
            self.deleting = Some(profile.id);
        }
        result
    }
}

impl Rename {
    /// Replace the profile label with an inline editor, or show its pencil action.
    /// Returns whether the label is being edited and an optional save action.
    pub fn row(
        &mut self,
        ui: &mut egui::Ui,
        profile: &ProfileInfo,
    ) -> (bool, Option<ProfileAction>) {
        use crate::widgets::{menu_icon, row_start};
        use egui_phosphor::regular as icon;
        if self.draft.as_ref().is_some_and(|(id, _)| *id == profile.id) {
            let mut cancel = ui.input(|i| i.key_pressed(egui::Key::Escape));
            cancel |= menu_icon(ui, icon::X, "Cancel rename").clicked();
            let mut save = menu_icon(ui, icon::CHECK, "Save profile name").clicked();
            let mut action = None;
            if let Some((id, name)) = &mut self.draft {
                row_start(ui, |ui| {
                    let field = ui.add(
                        egui::TextEdit::singleline(name)
                            .desired_width(ui.available_width())
                            .char_limit(96),
                    );
                    if std::mem::take(&mut self.focus) {
                        field.request_focus();
                    }
                    save |= field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                });
                if save && !cancel && !name.trim().is_empty() && name.len() <= 96 {
                    action = Some(ProfileAction::Rename(*id, name.trim().into()));
                }
            }
            if cancel || action.is_some() {
                self.draft = None;
            }
            (true, action)
        } else {
            if menu_icon(ui, icon::PENCIL_SIMPLE, "Rename profile on paired devices").clicked() {
                self.draft = Some((profile.id, profile.name.clone()));
                self.focus = true;
            }
            (false, None)
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    #[test]
    fn deletion_requires_confirmation_and_preserves_the_last_profile() {
        use egui::{Event, Shape};
        let ctx = egui::Context::default();
        let profile = ProfileInfo {
            id: tsunagi::DeviceIdentity::generate().endpoint_id(),
            name: "Research".into(),
        };
        let mut actions = Actions::default();
        let draw = |actions: &mut Actions, events, can_delete| {
            let mut action = None;
            let frame = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(280., 120.),
                    )),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        ui.spacing_mut().interact_size.y = 36.;
                        crate::widgets::menu_row(ui, |ui| {
                            action = actions.row(ui, &profile, can_delete).1;
                        });
                    });
                },
            );
            (frame, action)
        };
        let at = |frame: &egui::FullOutput, text: &str| {
            frame
                .shapes
                .iter()
                .find_map(|s| {
                    if let Shape::Text(t) = &s.shape
                        && t.galley.text() == text
                    {
                        Some(t.visual_bounding_rect().center())
                    } else {
                        None
                    }
                })
                .unwrap()
        };
        let pointer = |pos, pressed| {
            vec![
                Event::PointerMoved(pos),
                Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: Default::default(),
                },
            ]
        };
        let (frame, _) = draw(&mut actions, vec![], true);
        let trash = at(&frame, egui_phosphor::regular::TRASH);
        draw(&mut actions, pointer(trash, true), true);
        assert!(draw(&mut actions, pointer(trash, false), true).1.is_none());
        let (frame, _) = draw(&mut actions, vec![], true);
        let cancel = at(&frame, egui_phosphor::regular::X);
        draw(&mut actions, pointer(cancel, true), true);
        assert!(draw(&mut actions, pointer(cancel, false), true).1.is_none());
        assert!(actions.deleting.is_none());
        draw(&mut actions, vec![], true);
        draw(&mut actions, pointer(trash, true), true);
        draw(&mut actions, pointer(trash, false), true);
        let (frame, _) = draw(&mut actions, vec![], true);
        let confirm = at(&frame, "Delete for all");
        draw(&mut actions, pointer(confirm, true), true);
        assert_eq!(
            draw(&mut actions, pointer(confirm, false), true).1,
            Some(ProfileAction::Delete(profile.id))
        );
        draw(&mut actions, vec![], false);
        draw(&mut actions, pointer(trash, true), false);
        assert!(draw(&mut actions, pointer(trash, false), false).1.is_none());
        assert!(actions.deleting.is_none());
    }
    #[test]
    fn inline_rename_saves_on_enter_and_cancels_on_escape() {
        let ctx = egui::Context::default();
        let profile = ProfileInfo {
            id: tsunagi::DeviceIdentity::generate().endpoint_id(),
            name: "Old".into(),
        };
        let mut editor = Rename::default();
        let draw = |editor: &mut Rename, events| {
            let mut action = None;
            let _ = ctx.run(
                egui::RawInput {
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        ui.set_width(240.);
                        crate::widgets::menu_row(ui, |ui| {
                            action = editor.row(ui, &profile).1;
                        });
                    });
                },
            );
            action
        };
        for key in [egui::Key::Enter, egui::Key::Escape] {
            editor.draft = Some((profile.id, "New 日本語".into()));
            editor.focus = true;
            draw(&mut editor, vec![]);
            let action = draw(
                &mut editor,
                vec![egui::Event::Key {
                    key,
                    physical_key: Some(key),
                    pressed: true,
                    repeat: false,
                    modifiers: Default::default(),
                }],
            );
            if key == egui::Key::Enter {
                assert_eq!(
                    action,
                    Some(ProfileAction::Rename(profile.id, "New 日本語".into()))
                );
            } else {
                assert!(action.is_none());
            }
            assert!(editor.draft.is_none());
        }
    }
}
