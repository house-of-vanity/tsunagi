//! The Airs APK owns navigation, endpoint forms, the draft and the shared chat renderer.
use crate::settings::Settings;
use egui::Context;
use tsunagi_ui::{airs, deck::Deck};

#[derive(Default)]
pub(crate) struct AirsPhone {
    pub settings: Settings,
    pub chat: Option<tsunagi_ui::chat::Chat>,
    deck: Deck,
}

impl AirsPhone {
    pub fn back(&mut self) -> bool {
        if self.chat.as_mut().is_some_and(|chat| chat.back()) {
            return false;
        }
        self.chat = None;
        !self.deck.back()
    }

    #[cfg(target_os = "android")]
    pub fn wants_chat(&self) -> bool {
        self.deck.contains("airs", "chat") && self.chat.is_none()
    }

    pub fn draw(&mut self, ctx: &Context) -> bool {
        let mut finish = false;
        egui::TopBottomPanel::top("navigation").show(ctx, |ui| {
            ui.horizontal(|ui| {
                if tsunagi_ui::widgets::icon_button(ui, egui_phosphor::regular::ARROW_LEFT, "Back")
                    .clicked()
                {
                    finish = self.back();
                }
                ui.heading(
                    self.deck
                        .active()
                        .map_or("Airs", |(_, screen)| screen.title.as_str()),
                );
            });
        });
        let view = self.settings.catalog.view.clone();
        let unavailable = match self.settings.snapshot.as_ref() {
            Some(s) if airs::chat_available(&s.ai) => None,
            Some(_) => Some("Configure an AI endpoint to open Airs"),
            None => Some("Checking AI endpoints…"),
        };
        let error = self.settings.error().map(str::to_owned);
        let mut draw = |ctx: &Context, screen: &tsunagi_ui::deck::Screen| {
            match screen.kind {
                "endpoints" => {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        egui::ScrollArea::vertical().show(ui, |ui| self.settings.show(ui))
                    });
                }
                "chat" => {
                    if let Some(chat) = &mut self.chat {
                        chat.show(ctx);
                    }
                }
                _ => return false,
            }
            true
        };
        let mut panel = airs::Panel {
            view: view.as_deref(),
            unavailable,
            error: error.as_deref(),
            draw: &mut draw,
        };
        if self.deck.active().is_some() {
            self.deck.windows(ctx, true, &mut [&mut panel]);
        } else {
            egui::CentralPanel::default().show(ctx, |ui| self.deck.home(ui, &mut [&mut panel]));
        }
        finish
    }
}
