//! Device-group consent, membership, vault exchange and revocation on real endpoints.
#![allow(clippy::unwrap_used, clippy::expect_used)]
use iroh::EndpointId;
use tsunagi::{
    Agent,
    discovery::SharedMemoryDiscovery,
    identity::{GroupAction, ProfileAction},
    testing::{TestAgent, network, wait_until},
};

#[tokio::test]
async fn invitation_pairs_fresh_devices_and_syncs_only_selected_plugins() {
    let a = TestAgent::spawn(&SharedMemoryDiscovery::new())
        .await
        .unwrap();
    let b = TestAgent::spawn(&SharedMemoryDiscovery::new())
        .await
        .unwrap();
    let stranger = TestAgent::spawn(&SharedMemoryDiscovery::new())
        .await
        .unwrap();
    let owner = a.agent.profiles().await.unwrap().active;
    let (name, secret) = network("after admission");
    let net = a.agent.join_network(&name, &secret).await.unwrap();
    let invite = a
        .agent
        .device_group(GroupAction::CreateInvitation)
        .await
        .unwrap()
        .code
        .unwrap()
        .0;
    b.agent
        .device_group(GroupAction::JoinInvitation(
            invite.clone(),
            tsunagi::identity::Plugins {
                vpn: false,
                airs: true,
            },
        ))
        .await
        .unwrap();
    assert!(
        stranger
            .agent
            .device_group(GroupAction::UseCode(invite))
            .await
            .is_err()
    );
    assert!(!b.agent.is_active(net).await);
    let request = a
        .agent
        .device_group(GroupAction::List)
        .await
        .unwrap()
        .invites
        .remove(0);
    assert!(request.incoming);
    assert_eq!(request.device.id, b.agent.endpoint_id());
    a.agent
        .device_group(GroupAction::Accept(request.device.id, request.nonce))
        .await
        .unwrap();
    member(&a.agent, b.agent.endpoint_id(), true).await;
    member(&b.agent, a.agent.endpoint_id(), true).await;
    wait_until("shared workspace without VPN membership", || async {
        (b.agent.profiles().await.ok()?.active == owner).then_some(())
    })
    .await;
    assert!(b.agent.list_networks().await.unwrap().is_empty());
    b.agent
        .device_group(GroupAction::SetPlugin(tsunagi::identity::Plugin::Vpn, true))
        .await
        .unwrap();
    wait_until("VPN catches up after subscribing", || async {
        b.agent.is_active(net).await.then_some(())
    })
    .await;
    assert_ne!(a.agent.endpoint_id(), b.agent.endpoint_id());
    wait_until(
        "paired contacts still authenticate VPN membership",
        || async {
            b.agent
                .network_status(net)
                .await
                .ok()?
                .peers
                .iter()
                .any(|p| p.endpoint_id == a.agent.endpoint_id())
                .then_some(())
        },
    )
    .await;
    b.agent.shutdown().await;
    stranger.agent.shutdown().await;
    a.agent.shutdown().await;
}

#[tokio::test]
async fn declining_a_direct_request_clears_the_joiner_without_user_action() {
    let a = TestAgent::spawn(&SharedMemoryDiscovery::new())
        .await
        .unwrap();
    let b = TestAgent::spawn(&SharedMemoryDiscovery::new())
        .await
        .unwrap();
    let invite = a
        .agent
        .device_group(GroupAction::CreateInvitation)
        .await
        .unwrap()
        .code
        .unwrap()
        .0;
    b.agent
        .device_group(GroupAction::UseCode(invite))
        .await
        .unwrap();
    let request = a
        .agent
        .device_group(GroupAction::List)
        .await
        .unwrap()
        .invites
        .remove(0);
    a.agent
        .device_group(GroupAction::Dismiss(request.device.id, request.nonce))
        .await
        .unwrap();
    wait_until("request declined", || async {
        let view = b.agent.device_group(GroupAction::List).await.ok()?;
        (view.invites.is_empty() && view.members.is_empty()).then_some(())
    })
    .await;
    assert_eq!(b.agent.profiles().await.unwrap().entries.len(), 1);
    a.agent.shutdown().await;
    b.agent.shutdown().await;
}

#[tokio::test]
async fn three_fresh_devices_reach_one_another_without_a_common_vpn() {
    let a = TestAgent::spawn(&SharedMemoryDiscovery::new())
        .await
        .unwrap();
    let b = TestAgent::spawn(&SharedMemoryDiscovery::new())
        .await
        .unwrap();
    let c = TestAgent::spawn(&SharedMemoryDiscovery::new())
        .await
        .unwrap();
    for new_device in [&b, &c] {
        let code = a
            .agent
            .device_group(GroupAction::CreateInvitation)
            .await
            .unwrap()
            .code
            .unwrap()
            .0;
        new_device
            .agent
            .device_group(GroupAction::JoinInvitation(
                code,
                tsunagi::identity::Plugins {
                    vpn: false,
                    airs: false,
                },
            ))
            .await
            .unwrap();
        let pending = a
            .agent
            .device_group(GroupAction::List)
            .await
            .unwrap()
            .invites
            .remove(0);
        a.agent
            .device_group(GroupAction::Accept(pending.device.id, pending.nonce))
            .await
            .unwrap();
        member(&new_device.agent, a.agent.endpoint_id(), true).await;
    }
    wait_until(
        "siblings learn an authenticated direct connection",
        || async {
            b.agent
                .device_group(GroupAction::List)
                .await
                .ok()?
                .members
                .iter()
                .any(|d| d.id == c.agent.endpoint_id() && d.online)
                .then_some(())
        },
    )
    .await;
    #[derive(Debug)]
    struct Inventory;
    impl tsunagi::mesh::GroupService for Inventory {
        fn protocol(&self) -> &'static str {
            "inventory"
        }
        fn wire_version(&self) -> u16 {
            1
        }
        fn receive<'a>(
            &'a self,
            peer: tsunagi::mesh::GroupPeer,
            bytes: &'a [u8],
        ) -> tsunagi::BoxFuture<'a, tsunagi::Result<Vec<u8>>> {
            Box::pin(async move {
                let mut data = peer.device.as_bytes().to_vec();
                data.extend_from_slice(bytes);
                Ok(data)
            })
        }
    }
    b.agent
        .register_group_service(std::sync::Arc::new(Inventory))
        .unwrap();
    c.agent
        .register_group_service(std::sync::Arc::new(Inventory))
        .unwrap();
    let answer = c
        .agent
        .call_group_service(b.agent.endpoint_id(), "inventory", b"item")
        .await
        .unwrap();
    assert_eq!(&answer[..32], c.agent.endpoint_id().as_bytes());
    assert_eq!(&answer[32..], b"item");
    assert!(
        a.agent
            .call_group_service(b.agent.endpoint_id(), "inventory", b"item")
            .await
            .is_err()
    );
    let stranger = TestAgent::spawn(&SharedMemoryDiscovery::new())
        .await
        .unwrap();
    stranger
        .agent
        .register_group_service(std::sync::Arc::new(Inventory))
        .unwrap();
    assert!(
        stranger
            .agent
            .call_group_service(b.agent.endpoint_id(), "inventory", b"item")
            .await
            .is_err()
    );
    stranger.agent.shutdown().await;
    for node in [a, b, c] {
        node.agent.shutdown().await;
    }
}

#[tokio::test]
async fn profile_renames_sync_without_switching_and_reach_a_returning_device() {
    let d = SharedMemoryDiscovery::new();
    let a = TestAgent::spawn(&d).await.unwrap();
    let b = TestAgent::spawn(&d).await.unwrap();
    let (name, secret) = network("profile-names");
    let net = a.agent.join_network(&name, &secret).await.unwrap();
    b.agent.join_network(&name, &secret).await.unwrap();
    let profile = a.agent.profiles().await.unwrap().active;
    let active_b = b.agent.profiles().await.unwrap().active;
    pair(&a.agent, &b.agent).await;
    wait_until("profile imported", || async {
        b.agent
            .profiles()
            .await
            .ok()?
            .entries
            .iter()
            .any(|p| p.id == profile)
            .then_some(())
    })
    .await;
    a.agent
        .change_profile(ProfileAction::Rename(profile, "Research 日本語".into()))
        .await
        .unwrap();
    wait_until("rename replicated", || async {
        b.agent
            .profiles()
            .await
            .ok()?
            .entries
            .iter()
            .any(|p| p.id == profile && p.name == "Research 日本語")
            .then_some(())
    })
    .await;
    assert_eq!(a.agent.profiles().await.unwrap().active, profile);
    assert_eq!(b.agent.profiles().await.unwrap().active, active_b);
    assert!(a.agent.is_active(net).await);
    let dir = b.stop().await;
    a.agent
        .change_profile(ProfileAction::Rename(profile, "Final".into()))
        .await
        .unwrap();
    let b = Agent::spawn(tsunagi::testing::config_with(dir.path(), &d))
        .await
        .unwrap();
    wait_until("offline rename replicated", || async {
        b.profiles()
            .await
            .ok()?
            .entries
            .iter()
            .any(|p| p.id == profile && p.name == "Final")
            .then_some(())
    })
    .await;
    b.change_profile(ProfileAction::Rename(profile, "Phone edit".into()))
        .await
        .unwrap();
    wait_until("inactive profile rename returns to owner", || async {
        a.agent
            .profiles()
            .await
            .ok()?
            .entries
            .iter()
            .any(|p| p.id == profile && p.name == "Phone edit")
            .then_some(())
    })
    .await;
    assert_eq!(b.profiles().await.unwrap().active, active_b);
    a.agent.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn private_chat_writes_serialize_on_the_home_and_replicate_after_deletion() {
    use tsunagi::ai::{ObjectId, ObjectKind};
    let d = SharedMemoryDiscovery::new();
    let a = TestAgent::spawn(&d).await.unwrap();
    let b = TestAgent::spawn(&d).await.unwrap();
    let (name, secret) = network("private-chats");
    for node in [&a, &b] {
        node.agent.join_network(&name, &secret).await.unwrap();
    }
    let profile = a.agent.profiles().await.unwrap().active;
    let chat = ObjectId::new(ObjectKind::Chat, a.agent.endpoint_id());
    a.agent
        .write_ai_object(profile, chat, 0, Some("first".into()))
        .await
        .unwrap();
    assert!(
        b.agent
            .write_ai_object(profile, chat, 1, None)
            .await
            .is_err()
    );
    pair(&a.agent, &b.agent).await;
    wait_until("paired profile available", || async {
        b.agent
            .profiles()
            .await
            .ok()?
            .entries
            .iter()
            .any(|e| e.id == profile)
            .then_some(())
    })
    .await;
    b.agent
        .change_profile(ProfileAction::Select(profile))
        .await
        .unwrap();
    wait_until("chat replicated", || async {
        b.agent
            .ai_object(profile, chat)
            .await
            .ok()?
            .filter(|r| r.version == 1)
    })
    .await;
    let (left, right) = tokio::join!(
        a.agent
            .write_ai_object(profile, chat, 1, Some("left".into())),
        b.agent
            .write_ai_object(profile, chat, 1, Some("right".into()))
    );
    assert_ne!(left.is_ok(), right.is_ok());
    b.agent
        .write_ai_object(profile, chat, 2, None)
        .await
        .unwrap();
    assert!(
        a.agent
            .write_ai_object(profile, chat, 3, Some("replay".into()))
            .await
            .is_err()
    );
    assert!(
        b.agent
            .ai_object(profile, chat)
            .await
            .unwrap()
            .unwrap()
            .content
            .is_none()
    );
    a.agent.shutdown().await;
    b.agent.shutdown().await;
}

#[tokio::test]
async fn rotated_credentials_reach_a_returning_member_but_not_the_removed_device() {
    let d = SharedMemoryDiscovery::new();
    let a = TestAgent::spawn(&d).await.unwrap();
    let b = TestAgent::spawn(&d).await.unwrap();
    let c = TestAgent::spawn(&d).await.unwrap();
    let (name, secret) = network("rotate");
    let old = a.agent.join_network(&name, &secret).await.unwrap();
    for node in [&b, &c] {
        node.agent.join_network(&name, &secret).await.unwrap();
    }
    pair(&a.agent, &b.agent).await;
    pair(&a.agent, &c.agent).await;
    member(&b.agent, c.agent.endpoint_id(), true).await;
    wait_until("all credentials shared", || async {
        (a.agent.profiles().await.ok()?.entries.len() == 3
            && b.agent.profiles().await.ok()?.entries.len() == 3
            && c.agent.profiles().await.ok()?.entries.len() == 3)
            .then_some(())
    })
    .await;
    let removed = c.agent.endpoint_id();
    let dir_b = b.stop().await;
    let dir_c = c.stop().await;
    a.agent
        .device_group(GroupAction::Revoke(removed, vec![old]))
        .await
        .unwrap();
    let new = a.agent.list_networks().await.unwrap()[0].network_id;
    assert_ne!(new, old);
    assert!(!a.agent.is_active(old).await);
    let b = Agent::spawn(tsunagi::testing::config_with(dir_b.path(), &d))
        .await
        .unwrap();
    let c = Agent::spawn(tsunagi::testing::config_with(dir_c.path(), &d))
        .await
        .unwrap();
    wait_until("offline survivor switches network", || async {
        b.is_active(new).await.then_some(())
    })
    .await;
    member(&c, a.agent.endpoint_id(), false).await;
    assert!(c.network_secret(new).await.is_err());
    assert!(c.is_active(old).await);
    assert!(b.network_secret(old).await.is_err());
    pair(&a.agent, &c).await;
    wait_until("readmitted device receives replacement", || async {
        c.is_active(new).await.then_some(())
    })
    .await;
    a.agent.shutdown().await;
    b.shutdown().await;
    c.shutdown().await;
}

#[tokio::test]
async fn deleting_a_default_profile_converges_on_its_returning_owner() {
    let d = SharedMemoryDiscovery::new();
    let a = TestAgent::spawn(&d).await.unwrap();
    let b = TestAgent::spawn(&d).await.unwrap();
    let c = TestAgent::spawn_with(
        |mut cfg| {
            cfg.hostname = Some("studio-laptop".into());
            cfg
        },
        &d,
    )
    .await
    .unwrap();
    let (name, secret) = network("catalogue");
    for node in [&a, &b, &c] {
        node.agent.join_network(&name, &secret).await.unwrap();
    }
    let removed = c.agent.profiles().await.unwrap().active;
    assert!(
        c.agent
            .change_profile(ProfileAction::Delete(removed))
            .await
            .is_err()
    );
    pair(&a.agent, &b.agent).await;
    pair(&a.agent, &c.agent).await;
    wait_until("same named profiles everywhere", || async {
        let entries = a.agent.profiles().await.ok()?.entries;
        (entries.len() == 3
            && b.agent.profiles().await.ok()?.entries == entries
            && c.agent.profiles().await.ok()?.entries == entries)
            .then_some(())
    })
    .await;
    assert_eq!(
        a.agent
            .profiles()
            .await
            .unwrap()
            .entries
            .iter()
            .find(|p| p.id == removed)
            .unwrap()
            .name,
        "Default · studio-laptop"
    );
    let dir = c.stop().await;
    let catalogue = b
        .agent
        .change_profile(ProfileAction::Delete(removed))
        .await
        .unwrap();
    wait_until("online device removes the profile", || async {
        (a.agent.profiles().await.ok()?.entries == catalogue.entries).then_some(())
    })
    .await;
    let c = Agent::spawn(tsunagi::testing::config_with(dir.path(), &d))
        .await
        .unwrap();
    wait_until(
        "offline owner switches and removes stale signing key",
        || async {
            let profiles = c.profiles().await.ok()?;
            (profiles.active != removed
                && profiles.entries == catalogue.entries
                && !c.list_networks().await.ok()?.is_empty())
            .then_some(())
        },
    )
    .await;
    assert!(
        c.change_profile(ProfileAction::Select(removed))
            .await
            .is_err()
    );
    let created = c
        .change_profile(ProfileAction::Create("Shared".into()))
        .await
        .unwrap();
    wait_until("new profile is shared after restart", || async {
        (a.agent.profiles().await.ok()?.entries == created.entries
            && b.agent.profiles().await.ok()?.entries == created.entries)
            .then_some(())
    })
    .await;
    a.agent.shutdown().await;
    b.agent.shutdown().await;
    c.shutdown().await;
}

async fn pair(a: &Agent, b: &Agent) {
    let peer = b.endpoint_id();
    wait_until("authenticated pairing candidate", || async {
        a.device_group(GroupAction::List)
            .await
            .ok()?
            .candidates
            .iter()
            .any(|d| d.id == peer)
            .then_some(())
    })
    .await;
    let code = a
        .device_group(GroupAction::CreateCode)
        .await
        .unwrap()
        .code
        .unwrap()
        .0;
    b.device_group(GroupAction::UseCode(code.clone()))
        .await
        .unwrap();
    assert!(
        a.device_group(GroupAction::List)
            .await
            .unwrap()
            .code
            .is_none()
    );
    assert!(b.device_group(GroupAction::UseCode(code)).await.is_err());
    let nonce = wait_until("incoming invitation", || async {
        b.device_group(GroupAction::List)
            .await
            .ok()?
            .invites
            .into_iter()
            .find(|i| i.incoming && i.device.id == a.endpoint_id())
            .map(|i| i.nonce)
    })
    .await;
    assert!(
        !b.device_group(GroupAction::List)
            .await
            .unwrap()
            .members
            .iter()
            .any(|m| m.id == a.endpoint_id())
    );
    b.device_group(GroupAction::Accept(a.endpoint_id(), nonce))
        .await
        .unwrap();
    member(a, peer, true).await;
    member(b, a.endpoint_id(), true).await;
}

#[tokio::test]
async fn replacing_or_cancelling_a_code_revokes_it_before_admission() {
    let d = SharedMemoryDiscovery::new();
    let a = TestAgent::spawn(&d).await.unwrap();
    let b = TestAgent::spawn(&d).await.unwrap();
    let (name, secret) = network("cancel-code");
    for node in [&a, &b] {
        node.agent.join_network(&name, &secret).await.unwrap();
    }
    wait_until("issuer discovered", || async {
        b.agent
            .device_group(GroupAction::List)
            .await
            .ok()?
            .candidates
            .iter()
            .any(|d| d.id == a.agent.endpoint_id())
            .then_some(())
    })
    .await;
    let old = a
        .agent
        .device_group(GroupAction::CreateCode)
        .await
        .unwrap()
        .code
        .unwrap()
        .0;
    let new = a
        .agent
        .device_group(GroupAction::CreateCode)
        .await
        .unwrap()
        .code
        .unwrap()
        .0;
    assert_ne!(old, new);
    assert!(
        b.agent
            .device_group(GroupAction::UseCode(old))
            .await
            .is_err()
    );
    a.agent.device_group(GroupAction::CancelCode).await.unwrap();
    assert!(
        b.agent
            .device_group(GroupAction::UseCode(new))
            .await
            .is_err()
    );
    let group = b.agent.device_group(GroupAction::List).await.unwrap();
    assert!(group.invites.is_empty() && group.members.is_empty());
    assert_eq!(a.agent.profiles().await.unwrap().entries.len(), 1);
    assert_eq!(b.agent.profiles().await.unwrap().entries.len(), 1);
    a.agent.shutdown().await;
    b.agent.shutdown().await;
}

async fn member(a: &Agent, id: EndpointId, present: bool) {
    wait_until("membership converges", || async {
        (a.device_group(GroupAction::List)
            .await
            .ok()?
            .members
            .iter()
            .any(|d| d.id == id)
            == present)
            .then_some(())
    })
    .await;
}

#[tokio::test]
async fn any_member_can_unlink_and_reinvite_a_device_without_switching_its_profile() {
    let d = SharedMemoryDiscovery::new();
    let a = TestAgent::spawn(&d).await.unwrap();
    let b = TestAgent::spawn(&d).await.unwrap();
    let c = TestAgent::spawn(&d).await.unwrap();
    let (name, secret) = network("common");
    for node in [&a, &b, &c] {
        node.agent.join_network(&name, &secret).await.unwrap();
    }
    let initial = b.agent.profiles().await.unwrap().active;
    pair(&a.agent, &b.agent).await;
    pair(&a.agent, &c.agent).await;
    member(&b.agent, c.agent.endpoint_id(), true).await;
    wait_until("three profiles", || async {
        (b.agent.profiles().await.ok()?.entries.len() == 3).then_some(())
    })
    .await;
    assert_eq!(b.agent.profiles().await.unwrap().active, initial);
    b.agent
        .device_group(GroupAction::Unlink(a.agent.endpoint_id()))
        .await
        .unwrap();
    member(&c.agent, a.agent.endpoint_id(), false).await;
    member(&a.agent, c.agent.endpoint_id(), false).await;
    pair(&c.agent, &a.agent).await;
    let new = b
        .agent
        .change_profile(ProfileAction::Create("Work".into()))
        .await
        .unwrap()
        .active;
    wait_until("new profile syncs after readmission", || async {
        a.agent
            .profiles()
            .await
            .ok()?
            .entries
            .iter()
            .any(|p| p.id == new)
            .then_some(())
    })
    .await;
    for node in [a, b, c] {
        node.agent.shutdown().await;
    }
}
