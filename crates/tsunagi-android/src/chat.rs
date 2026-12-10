//! Attach the shared Airs screen to the agent owned by the VPN service.
use std::sync::{Arc, Weak};
use tsunagi::{
    Agent,
    identity::{ProfileAction, Profiles},
    iroh_types::EndpointId,
};
use tsunagi_ai::{Command, Service, Snapshot};
pub(crate) struct Gateway {
    handle: tokio::runtime::Handle,
    agent: Agent,
    service: Arc<Service>,
}
impl Gateway {
    pub(crate) async fn open(agent: Agent, path: std::path::PathBuf) -> Result<Arc<Self>, String> {
        let address = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
        let service = Service::open(agent.clone(), path, address).await?;
        Ok(Arc::new(Self {
            handle: tokio::runtime::Handle::current(),
            agent,
            service,
        }))
    }
    #[cfg(target_os = "android")]
    pub(crate) fn status(
        &self,
    ) -> tokio::sync::oneshot::Receiver<Option<tsunagi_ui::about::AirsStatus>> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let service = self.service.clone();
        self.handle.spawn(async move {
            let value = service.scoped_command(None, Command::List).await.ok();
            let _ = tx.send(value.as_ref().map(Into::into));
        });
        rx
    }
    pub(crate) fn screen(self: &Arc<Self>, ctx: &egui::Context) -> tsunagi_ui::chat::Chat {
        tsunagi_ui::chat::Chat::new(ctx, &self.handle, PhoneHost(Arc::downgrade(self)))
    }
}
struct PhoneHost(Weak<Gateway>);
impl tsunagi_ui::chat::Host for PhoneHost {
    async fn connect(&self) -> Result<(Profiles, Snapshot), String> {
        let gateway = self.0.upgrade().ok_or("Android agent stopped")?;
        let profiles = gateway.agent.profiles().await.map_err(|e| e.to_string())?;
        let workspace = gateway
            .service
            .scoped_command(
                None,
                Command::ForProfile {
                    expected: profiles.active.to_string(),
                    command: Box::new(Command::Workspace),
                },
            )
            .await?;
        Ok((profiles, workspace))
    }
    async fn switch(&self, id: EndpointId) -> Result<(), String> {
        self.0
            .upgrade()
            .ok_or("Android agent stopped")?
            .agent
            .change_profile(ProfileAction::Select(id))
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use tsunagi_ui::chat::Host;
    #[tokio::test]
    async fn phone_connects_to_its_own_agent_and_rebuilds_the_gateway_after_a_profile_switch() {
        let phone =
            tsunagi::testing::TestAgent::spawn(&tsunagi::discovery::SharedMemoryDiscovery::new())
                .await
                .unwrap();
        let gateway = Gateway::open(phone.agent.clone(), phone.dir.path().join("ai.sqlite"))
            .await
            .unwrap();
        let host = PhoneHost(Arc::downgrade(&gateway));
        let (first, workspace) = host.connect().await.unwrap();
        let ctx = egui::Context::default();
        let mut screen = crate::view::Phone::default();
        screen.attach_chat(&ctx, Ok(&gateway));
        let second = phone
            .agent
            .change_profile(ProfileAction::Create("Work".into()))
            .await
            .unwrap()
            .active;
        assert_ne!(second, first.active);
        let (profiles, work) = host.connect().await.unwrap();
        assert_eq!(profiles.active, second);
        assert_ne!(workspace.workspace_key, work.workspace_key);
        host.switch(first.active).await.unwrap();
        assert_eq!(host.connect().await.unwrap().0.active, first.active);
        drop(screen);
        drop(gateway);
        phone.agent.shutdown().await;
    }
}
