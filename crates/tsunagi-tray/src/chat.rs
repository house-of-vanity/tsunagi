use eframe::egui;
use tsunagi::identity::{ProfileAction, Profiles};
use tsunagi::iroh_types::EndpointId;
struct Desktop;
impl tsunagi_ui::chat::Host for Desktop {
    async fn connect(&self) -> Result<(Profiles, tsunagi_ai::Snapshot), String> {
        let profiles = tsunagi::ipc::profiles(&crate::agent::resolve_socket(), ProfileAction::List)
            .await
            .map_err(|e| e.to_string())?;
        let p = profiles.active;
        let view = crate::ai::request(
            &format!("profile.{p}"),
            tsunagi_ai::Command::Workspace,
            Some(p.to_string()),
        )
        .await?;
        Ok((profiles, view))
    }
    async fn profiles(&self) -> Result<Profiles, String> {
        tsunagi::ipc::profiles(&crate::agent::resolve_socket(), ProfileAction::List)
            .await
            .map_err(|e| e.to_string())
    }
    async fn rename(&self, id: EndpointId, name: String) -> Result<(), String> {
        tsunagi::ipc::profiles(
            &crate::agent::resolve_socket(),
            ProfileAction::Rename(id, name),
        )
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
    }
    async fn delete(&self, id: EndpointId) -> Result<(), String> {
        tsunagi::ipc::profiles(&crate::agent::resolve_socket(), ProfileAction::Delete(id))
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
    async fn switch(&self, id: EndpointId) -> Result<(), String> {
        tsunagi::ipc::profiles(&crate::agent::resolve_socket(), ProfileAction::Select(id))
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}
pub(crate) fn screen(
    ctx: &egui::Context,
    handle: &tokio::runtime::Handle,
) -> tsunagi_ui::chat::Chat {
    tsunagi_ui::chat::Chat::new(ctx, handle, Desktop)
}
pub(crate) struct Chat(tsunagi_ui::chat::Chat);
impl Chat {
    pub(crate) fn new(cc: &eframe::CreationContext<'_>, handle: &tokio::runtime::Handle) -> Self {
        cc.egui_ctx.set_fonts(tsunagi_ui::app_fonts());
        Self(screen(&cc.egui_ctx, handle))
    }
}
impl eframe::App for Chat {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        self.0.show(ctx);
    }
}
