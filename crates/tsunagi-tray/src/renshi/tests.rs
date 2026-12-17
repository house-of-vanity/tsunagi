#![allow(clippy::unwrap_used)]
use super::*;

#[test]
fn progress_stays_in_its_profile_and_incomplete_updates_are_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let profile = [3; 32];
    let path = dir.path().join(hex::encode(profile));
    std::fs::create_dir(&path).unwrap();
    let path = path.join("models-progress.json");
    let valid = r#"{"model":"ViT-B-32","percent":51,"bytes_per_second":2012}"#;
    std::fs::write(&path, valid).unwrap();
    assert_eq!(progress(dir.path(), profile).unwrap().percent, 51);
    assert!(progress(dir.path(), [5; 32]).is_none());
    for bad in [
        valid.replace("51", "101"),
        valid.replace("ViT-B-32", "bad\\nline"),
        "{".into(),
        " ".repeat(8192) + valid,
    ] {
        std::fs::write(&path, bad).unwrap();
        assert!(progress(dir.path(), profile).is_none());
    }
}

#[test]
fn network_bootstrap_preserves_existing_even_paused_networks_and_avoids_name_collisions() {
    use tsunagi::ipc::{NetworkReport, StatusReport};
    let mut group = tsunagi::identity::DeviceGroup::default();
    let mut status = StatusReport::default();
    let name = network_name(&group, &status, 0x004a).unwrap();
    assert_eq!(name, "renshi-004a");
    group
        .networks
        .push((tsunagi::NetworkId::from_bytes([1; 32]), name));
    assert_eq!(
        network_name(&group, &status, 0x004a).unwrap(),
        "renshi-004b"
    );
    status.networks.push(NetworkReport::default());
    assert_eq!(network_name(&group, &status, 0x004a), None);
    status.networks.clear();
    group.plugins.vpn = false;
    assert_eq!(network_name(&group, &status, 0x004a), None);
}

#[test]
fn stale_window_cannot_start_stop_or_open_another_profile() {
    let action = Request {
        profile: [1; 32],
        command: Command::Open,
    };
    assert_eq!(action.for_profile([2; 32]), None);
    assert_eq!(action.for_profile([1; 32]), Some(Command::Open));
    assert!(serde_json::from_str::<Request>(r#"{"profile":"bogus","command":"Open"}"#).is_err());
}
