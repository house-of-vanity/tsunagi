//! Inline profile naming shared by desktop, Android and Airs.
use tsunagi::identity::{ProfileAction, ProfileInfo};

/// A transient name draft; renaming never changes profile identity or selection.
#[derive(Clone, Default)]
pub struct Rename {
    draft: Option<(tsunagi::iroh_types::EndpointId, String)>,
    focus: bool,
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
            if menu_icon(ui, icon::PENCIL_SIMPLE, "Rename profile on this device").clicked() {
                self.draft = Some((profile.id, profile.name.clone()));
                self.focus = true;
            }
            (false, None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
