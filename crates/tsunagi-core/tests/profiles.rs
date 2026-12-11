//! A local profile switch is an agent operation, including after a restart.
#![allow(clippy::unwrap_used, clippy::expect_used)]
use tsunagi::{
    Agent,
    discovery::SharedMemoryDiscovery,
    identity::ProfileAction,
    testing::{TestAgent, config_with, network},
};

#[tokio::test]
async fn renaming_a_profile_preserves_identity_networks_and_survives_restart() {
    let d = SharedMemoryDiscovery::new();
    let a = TestAgent::spawn(&d).await.unwrap();
    let initial = a.agent.profiles().await.unwrap();
    let device = a.agent.endpoint_id();
    let (name, secret) = network("rename-profile");
    let net = a.agent.join_network(&name, &secret).await.unwrap();
    let renamed = a
        .agent
        .change_profile(ProfileAction::Rename(initial.active, "日本語 Work".into()))
        .await
        .unwrap();
    assert_eq!(renamed.active, initial.active);
    assert_eq!(renamed.entries[0].name, "日本語 Work");
    assert_eq!(a.agent.endpoint_id(), device);
    assert_eq!(a.agent.status().await.unwrap().networks[0].network_id, net);
    for bad in [
        "".to_owned(),
        " ".into(),
        "bad\nname".into(),
        "a".repeat(97),
    ] {
        assert!(
            a.agent
                .change_profile(ProfileAction::Rename(initial.active, bad))
                .await
                .is_err()
        );
    }
    assert!(
        a.agent
            .change_profile(ProfileAction::Rename(device, "Missing".into()))
            .await
            .is_err()
    );
    assert_eq!(a.agent.profiles().await.unwrap(), renamed);
    let other = a
        .agent
        .change_profile(ProfileAction::Create("Other".into()))
        .await
        .unwrap();
    assert!(
        a.agent
            .change_profile(ProfileAction::Rename(initial.active, "other".into()))
            .await
            .is_err()
    );
    assert_eq!(a.agent.profiles().await.unwrap(), other);
    let dir = a.stop().await;
    let a = Agent::spawn(config_with(dir.path(), &d)).await.unwrap();
    assert_eq!(a.profiles().await.unwrap(), other);
    a.shutdown().await;
}

#[tokio::test]
async fn authenticated_peers_observe_the_selected_profile_after_switching() {
    let d = SharedMemoryDiscovery::new();
    let a = TestAgent::spawn(&d).await.unwrap();
    let b = TestAgent::spawn(&d).await.unwrap();
    let (name, secret) = network("profiles");
    let net = a.agent.join_network(&name, &secret).await.unwrap();
    b.agent.join_network(&name, &secret).await.unwrap();
    let initial = a.agent.profiles().await.unwrap().active;
    wait_profile(&b.agent, net, &a.agent, initial).await;
    let work = a
        .agent
        .change_profile(ProfileAction::Create("Work".into()))
        .await
        .unwrap();
    a.agent.join_network(&name, &secret).await.unwrap();
    wait_profile(&b.agent, net, &a.agent, work.active).await;
    a.agent.shutdown().await;
    b.agent.shutdown().await;
}

async fn wait_profile(
    observer: &Agent,
    net: tsunagi::NetworkId,
    peer: &Agent,
    expected: iroh::EndpointId,
) {
    tsunagi::testing::wait_until("peer announces active profile", || async {
        observer
            .network_status(net)
            .await
            .ok()?
            .peers
            .iter()
            .any(|p| p.endpoint_id == peer.endpoint_id() && p.profile == Some(expected))
            .then_some(())
    })
    .await;
}

#[tokio::test]
async fn upgrading_a_v10_store_assigns_existing_networks_to_default() {
    let d = SharedMemoryDiscovery::new();
    let a = TestAgent::spawn(&d).await.unwrap();
    let device = a.agent.endpoint_id();
    let (name, secret) = network("legacy");
    let net = a.agent.join_network(&name, &secret).await.unwrap();
    let dir = a.stop().await;
    let path = dir.path().join("state/state.sqlite");
    tokio::task::spawn_blocking(move || {
        let db = rusqlite::Connection::open(path).unwrap();
        db.execute_batch(
            "DROP TABLE parked_networks; DROP TABLE identity_profiles; DROP TABLE profile_network_records; DROP TABLE deleted_profiles; DELETE FROM settings WHERE key='device_group_v1'; PRAGMA user_version=10;",
        )
        .unwrap();
    })
    .await
    .unwrap();
    let a = Agent::spawn(config_with(dir.path(), &d)).await.unwrap();
    let profiles = a.profiles().await.unwrap();
    assert_eq!(profiles.entries.len(), 1);
    assert_eq!(profiles.entries[0].name, "Default");
    assert_eq!(profiles.entries[0].id, profiles.active);
    assert_ne!(profiles.active, device);
    assert_eq!(a.endpoint_id(), device);
    assert!(a.is_active(net).await);
    a.shutdown().await;
    let restarted = Agent::spawn(config_with(dir.path(), &d)).await.unwrap();
    assert_eq!(restarted.profiles().await.unwrap(), profiles);
    assert_eq!(restarted.endpoint_id(), device);
    assert!(restarted.is_active(net).await);
    restarted.shutdown().await;
}

#[tokio::test]
async fn switching_preserves_device_id_and_each_profiles_networks_and_start_policy() {
    let d = SharedMemoryDiscovery::new();
    let a = TestAgent::spawn(&d).await.unwrap();
    let device = a.agent.endpoint_id();
    let initial = a.agent.profiles().await.unwrap();
    assert_eq!(initial.entries.len(), 1);
    assert_ne!(initial.active, device);
    let (name, secret) = network("first");
    let net = a.agent.join_network(&name, &secret).await.unwrap();
    let (name2, secret2) = network("paused");
    let paused = a.agent.join_network(&name2, &secret2).await.unwrap();
    a.agent.pause_network(paused).await.unwrap();
    assert!(a.agent.network_enabled_in_profiles(net).await.unwrap());
    assert!(!a.agent.network_enabled_in_profiles(paused).await.unwrap());
    let other = a
        .agent
        .change_profile(ProfileAction::Create("Work".into()))
        .await
        .unwrap();
    assert_ne!(initial.active, other.active);
    assert_eq!(a.agent.endpoint_id(), device);
    assert!(a.agent.list_networks().await.unwrap().is_empty());
    assert!(!a.agent.is_active(net).await);
    assert!(a.agent.network_enabled_in_profiles(net).await.unwrap());
    assert!(!a.agent.network_enabled_in_profiles(paused).await.unwrap());
    assert!(a.agent.network_secret(net).await.is_err());
    assert!(
        a.agent
            .change_profile(ProfileAction::Create("Work".into()))
            .await
            .is_err()
    );
    assert!(
        a.agent
            .change_profile(ProfileAction::Select(device))
            .await
            .is_err()
    );
    assert_eq!(a.agent.profiles().await.unwrap(), other);
    a.agent
        .join_network_with_broadcast(&name, &secret, Some(false))
        .await
        .unwrap();
    a.agent
        .change_profile(ProfileAction::Select(initial.active))
        .await
        .unwrap();
    assert!(a.agent.is_active(net).await);
    assert!(!a.agent.is_active(paused).await);
    assert!(
        a.agent
            .list_networks()
            .await
            .unwrap()
            .iter()
            .find(|r| r.network_id == net)
            .unwrap()
            .broadcast
    );
    a.agent
        .change_profile(ProfileAction::Select(other.active))
        .await
        .unwrap();
    let dir = a.stop().await;
    let restarted = Agent::spawn(config_with(dir.path(), &d)).await.unwrap();
    assert_eq!(restarted.profiles().await.unwrap(), other);
    assert_eq!(restarted.endpoint_id(), device);
    let nets = restarted.list_networks().await.unwrap();
    assert_eq!(nets.len(), 1);
    assert!(nets[0].active);
    assert!(!nets[0].broadcast);
    restarted.shutdown().await;
}
