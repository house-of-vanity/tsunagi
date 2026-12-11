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
    pub(crate) fn settings(
        self: &Arc<Self>,
        action: crate::settings::Action,
    ) -> crate::settings::Response {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let gateway = self.clone();
        self.handle.spawn(async move {
            let _ = tx.send(gateway.configure(action).await);
        });
        rx
    }
    async fn configure(
        &self,
        action: crate::settings::Action,
    ) -> Result<crate::settings::Snapshot, String> {
        let mut result = None;
        match action {
            crate::settings::Action::Refresh => {}
            crate::settings::Action::Profile(action) => {
                self.agent
                    .change_profile(action)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            crate::settings::Action::Ai { profile, command } => {
                result = Some(
                    self.service
                        .scoped_command(
                            None,
                            Command::ForProfile {
                                expected: profile,
                                command: Box::new(command),
                            },
                        )
                        .await?,
                );
            }
        }
        let profiles = self.agent.profiles().await.map_err(|e| e.to_string())?;
        let ai = if let Some(view) = result {
            if view.profile != profiles.active.to_string() {
                return Err("Active profile changed. Reopen AI settings.".into());
            }
            view
        } else {
            self.service
                .scoped_command(
                    None,
                    Command::ForProfile {
                        expected: profiles.active.to_string(),
                        command: Box::new(Command::List),
                    },
                )
                .await?
        };
        Ok(crate::settings::Snapshot { profiles, ai })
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
    async fn profiles(&self) -> Result<Profiles, String> {
        self.0
            .upgrade()
            .ok_or("Android agent stopped")?
            .agent
            .profiles()
            .await
            .map_err(|e| e.to_string())
    }
    async fn rename(&self, id: EndpointId, name: String) -> Result<(), String> {
        self.0
            .upgrade()
            .ok_or("Android agent stopped")?
            .agent
            .change_profile(ProfileAction::Rename(id, name))
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
    async fn delete(&self, id: EndpointId) -> Result<(), String> {
        self.0
            .upgrade()
            .ok_or("Android agent stopped")?
            .agent
            .change_profile(ProfileAction::Delete(id))
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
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
    async fn phone_settings_save_tokenless_endpoints_and_reject_edits_after_profile_switch() {
        use crate::settings::Action;
        let phone =
            tsunagi::testing::TestAgent::spawn(&tsunagi::discovery::SharedMemoryDiscovery::new())
                .await
                .unwrap();
        let gateway = Gateway::open(phone.agent.clone(), phone.dir.path().join("ai.sqlite"))
            .await
            .unwrap();
        let initial = gateway.settings(Action::Refresh).await.unwrap().unwrap();
        let profile = initial.profiles.active.to_string();
        let save = || Command::Save {
            id: None,
            name: "llama.cpp".into(),
            codex: false,
            cli: Default::default(),
            selection: None,
            address: "http://127.0.0.1:8080/v1".into(),
            key: None,
        };
        let configured = gateway
            .configure(Action::Ai {
                profile: profile.clone(),
                command: save(),
            })
            .await
            .unwrap();
        assert_eq!(configured.ai.mine.len(), 1);
        assert_eq!(configured.ai.mine[0].name, "llama.cpp");
        let work = gateway
            .configure(Action::Profile(ProfileAction::Create("Work".into())))
            .await
            .unwrap();
        assert_ne!(work.profiles.active, initial.profiles.active);
        assert!(work.ai.mine.is_empty());
        assert!(
            gateway
                .configure(Action::Ai {
                    profile,
                    command: save()
                })
                .await
                .is_err()
        );
        let restored = gateway
            .configure(Action::Profile(ProfileAction::Select(
                initial.profiles.active,
            )))
            .await
            .unwrap();
        assert_eq!(restored.ai.mine.len(), 1);
        drop(gateway);
        phone.agent.shutdown().await;
    }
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
        host.delete(first.active).await.unwrap();
        let remaining = host.profiles().await.unwrap();
        assert_eq!(remaining.active, second);
        assert_eq!(remaining.entries.len(), 1);
        assert!(host.delete(second).await.is_err());
        assert_eq!(host.profiles().await.unwrap().active, second);
        drop(screen);
        drop(gateway);
        phone.agent.shutdown().await;
    }
}
