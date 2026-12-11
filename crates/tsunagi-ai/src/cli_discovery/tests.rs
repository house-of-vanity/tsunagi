#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
use std::fs;

fn fixture(path: &Path) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, b"fixture").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

#[test]
fn finder_search_includes_both_homebrew_prefixes_app_bundle_and_user_node_installations() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let home = root.join("Users/developer");
    for path in [
        root.join("opt/homebrew/bin/codex"),
        root.join("usr/local/bin/codex"),
        home.join("Applications/Codex.app/Contents/Resources/codex"),
        root.join("Applications/ChatGPT.app/Contents/Resources/codex-cli/bin/codex"),
        home.join("Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex"),
        home.join(".nvm/versions/node/v22.5.0/bin/codex"),
    ] {
        fixture(&path);
    }
    let mut dirs = vec![root.join("opt/homebrew/bin")];
    mac_locations(root, &home, &mut dirs);
    node_locations(&home.join(".nvm"), &mut dirs);
    let found = in_dirs(&dirs, &["codex"]);
    assert_eq!(found.len(), 6);
    assert_eq!(found[0], root.join("opt/homebrew/bin/codex"));
}

#[test]
fn explicit_path_never_falls_back_to_another_installation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("my custom codex (local)");
    fixture(&path);
    assert_eq!(candidates(path.to_str().unwrap()), [path]);
    assert!(candidates(dir.path().join("missing executable").to_str().unwrap()).is_empty());
}

#[test]
fn automatic_selection_prefers_login_and_manual_selection_is_scoped_to_its_matches() {
    let choices = [
        CliStatus::Unavailable,
        CliStatus::LoginRequired,
        CliStatus::SignedIn,
    ]
    .map(|status| Install {
        path: PathBuf::new(),
        status,
    });
    assert_eq!(preferred(&choices), Some(2));
    assert_eq!(preferred(&choices[..2]), Some(1));
    assert_eq!(preferred(&choices[..1]), Some(0));
    assert_eq!(preferred(&[]), None);
}
