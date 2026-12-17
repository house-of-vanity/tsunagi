//! The host owns the Airs service and authenticates companion requests at the Binder boundary.
use std::sync::Arc;
use tsunagi::Agent;
use tsunagi_ai::{Command, Service};

pub(crate) struct Gateway {
    #[cfg(target_os = "android")]
    handle: tokio::runtime::Handle,
    agent: Agent,
    service: Arc<Service>,
}
impl Gateway {
    pub(crate) async fn open(agent: Agent, path: std::path::PathBuf) -> Result<Arc<Self>, String> {
        let address = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
        let service = Service::open(agent.clone(), path, address).await?;
        Ok(Arc::new(Self {
            #[cfg(target_os = "android")]
            handle: tokio::runtime::Handle::current(),
            agent,
            service,
        }))
    }
    #[cfg(target_os = "android")]
    pub(crate) fn dispatch(
        self: &Arc<Self>,
        request: zeroize::Zeroizing<Vec<u8>>,
    ) -> Result<Vec<u8>, String> {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let gateway = self.clone();
        self.handle.spawn(async move {
            let result = tokio::time::timeout(
                std::time::Duration::from_secs(30),
                gateway.addon_request(&request),
            )
            .await;
            let _ = tx.send(result.unwrap_or_else(|_| Err("Airs command timed out".into())));
        });
        rx.recv_timeout(std::time::Duration::from_secs(31))
            .map_err(|_| "Airs gateway stopped".to_string())?
    }

    async fn addon_request(&self, request: &[u8]) -> Result<Vec<u8>, String> {
        use crate::settings::{Action, IPC_LIMIT};
        if !self.agent.plugins().airs || request.len() > IPC_LIMIT {
            return Err("Airs is disabled or request too large".into());
        }
        let action: Action = serde_json::from_slice(request).map_err(|_| "Invalid Airs command")?;
        let mut reply = self.configure(action).await?;
        if !self.agent.plugins().airs
            || self
                .agent
                .profiles()
                .await
                .map_err(|e| e.to_string())?
                .active
                != reply.profiles.active
        {
            return Err("Airs access changed".into());
        }
        reply
            .profiles
            .entries
            .retain(|entry| entry.id == reply.profiles.active);
        let bytes = serde_json::to_vec(&reply).map_err(|_| "Could not encode Airs response")?;
        if bytes.len() > IPC_LIMIT {
            return Err("Airs response too large".into());
        }
        Ok(bytes)
    }

    async fn configure(
        &self,
        action: crate::settings::Action,
    ) -> Result<crate::settings::Snapshot, String> {
        let mut result = None;
        match action {
            crate::settings::Action::Workspace => {
                let profile = self
                    .agent
                    .profiles()
                    .await
                    .map_err(|e| e.to_string())?
                    .active;
                result = Some(
                    self.service
                        .scoped_command(
                            None,
                            Command::ForProfile {
                                expected: profile.to_string(),
                                command: Box::new(Command::Workspace),
                            },
                        )
                        .await?,
                );
            }
            crate::settings::Action::Refresh => {}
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
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use tsunagi::identity::ProfileAction;
    async fn workspace(gateway: &Gateway) -> crate::settings::Snapshot {
        let query = serde_json::to_vec(&crate::settings::Action::Workspace).unwrap();
        let reply = gateway.addon_request(&query).await.unwrap();
        serde_json::from_slice(&reply).unwrap()
    }
    #[tokio::test]
    async fn addon_channel_requires_an_enabled_subscription_and_rejects_profile_management() {
        use tsunagi::identity::{GroupAction, Plugin};
        let phone =
            tsunagi::testing::TestAgent::spawn(&tsunagi::discovery::SharedMemoryDiscovery::new())
                .await
                .unwrap();
        let gateway = Gateway::open(phone.agent.clone(), phone.dir.path().join("ai.sqlite"))
            .await
            .unwrap();
        let query = serde_json::to_vec(&crate::settings::Action::Workspace).unwrap();
        let reply = gateway.addon_request(&query).await.unwrap();
        let snapshot: crate::settings::Snapshot = serde_json::from_slice(&reply).unwrap();
        assert!(snapshot.ai.workspace_key.is_some());
        assert_eq!(snapshot.profiles.entries.len(), 1);
        assert!(
            gateway
                .addon_request(br#"{"Profile":{"Create":"Bad"}}"#)
                .await
                .is_err()
        );
        assert!(
            gateway
                .addon_request(&vec![0; crate::settings::IPC_LIMIT + 1])
                .await
                .is_err()
        );
        phone
            .agent
            .device_group(GroupAction::SetPlugin(Plugin::Airs, false))
            .await
            .unwrap();
        assert!(gateway.addon_request(&query).await.is_err());
        drop(gateway);
        phone.agent.shutdown().await;
    }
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
        let initial = gateway.configure(Action::Refresh).await.unwrap();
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
        phone
            .agent
            .change_profile(ProfileAction::Create("Work".into()))
            .await
            .unwrap();
        let work = gateway.configure(Action::Refresh).await.unwrap();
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
        phone
            .agent
            .change_profile(ProfileAction::Select(initial.profiles.active))
            .await
            .unwrap();
        let restored = gateway.configure(Action::Refresh).await.unwrap();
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
        let first = workspace(&gateway).await;
        let second = phone
            .agent
            .change_profile(ProfileAction::Create("Work".into()))
            .await
            .unwrap()
            .active;
        assert_ne!(second, first.profiles.active);
        let work = workspace(&gateway).await;
        assert_eq!(work.profiles.active, second);
        assert_eq!(work.profiles.entries.len(), 1);
        assert_ne!(first.ai.workspace_key, work.ai.workspace_key);
        phone
            .agent
            .change_profile(ProfileAction::Select(first.profiles.active))
            .await
            .unwrap();
        assert_eq!(
            workspace(&gateway).await.profiles.active,
            first.profiles.active
        );
        phone
            .agent
            .change_profile(ProfileAction::Delete(first.profiles.active))
            .await
            .unwrap();
        let remaining = workspace(&gateway).await.profiles;
        assert_eq!(remaining.active, second);
        assert_eq!(remaining.entries.len(), 1);
        assert!(
            phone
                .agent
                .change_profile(ProfileAction::Delete(second))
                .await
                .is_err()
        );
        assert_eq!(workspace(&gateway).await.profiles.active, second);
        drop(gateway);
        phone.agent.shutdown().await;
    }
}
