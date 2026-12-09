//! A packaged macOS tray has no sibling tsng executable. Exercise that layout
//! using the native binary on each CI host without credentials or network access.
#![allow(clippy::unwrap_used, clippy::expect_used)]
use std::{path::Path, process::Stdio, time::Duration};
use tokio::io::{AsyncBufReadExt, BufReader};
use tsunagi_ai::codex_cli::{CliStatus, inspect};

fn cli(dir: &Path, version: &str, login: i32) -> std::path::PathBuf {
    #[cfg(windows)]
    let (name, script) = (
        "test codex.cmd",
        format!(
            "@echo off\r\nif \"%~1\"==\"--version\" (echo {version}&exit /b 0)\r\nif \"%~1 %~2\"==\"login status\" exit /b {login}\r\nexit /b 90\r\n"
        ),
    );
    #[cfg(unix)]
    let (name, script) = (
        "test codex",
        format!(
            "#!/bin/sh\ncase \"$1 $2\" in\n'--version ') echo '{version}';;\n'login status') exit {login};;\n*) exit 90;;\nesac\n"
        ),
    );
    let p = dir.join(name);
    std::fs::write(&p, script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    p
}

#[tokio::test]
async fn distinguishes_missing_cli_sign_in_and_failed_checks() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(
        inspect(&dir.path().join("missing")).await,
        CliStatus::Unavailable
    );
    for (version, exit, expected) in [
        ("other 1.0", 0, CliStatus::Unavailable),
        ("codex-cli 1.0", 0, CliStatus::SignedIn),
        ("codex-cli 1.0", 1, CliStatus::LoginRequired),
        ("codex-cli 1.0", 90, CliStatus::LoginUnknown),
    ] {
        let p = cli(dir.path(), version, exit);
        assert_eq!(inspect(&p).await, expected);
    }
}

#[tokio::test]
async fn standalone_tray_registers_worker_and_reports_its_own_login_only_to_owner() {
    let dir = tempfile::tempdir().unwrap();
    let installed = dir.path().join("Tsunagi.app/Contents/MacOS");
    std::fs::create_dir_all(&installed).unwrap();
    let tray = installed.join(format!("tsunagi-tray{}", std::env::consts::EXE_SUFFIX));
    std::fs::copy(env!("CARGO_BIN_EXE_tsunagi-tray"), &tray).unwrap();
    let path = cli(dir.path(), "codex-cli 1.0", 0);
    let mut child = tokio::process::Command::new(tray)
        .arg("--codex-worker")
        .arg(&path)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut registration = String::new();
    tokio::time::timeout(
        Duration::from_secs(8),
        BufReader::new(child.stdout.take().unwrap()).read_line(&mut registration),
    )
    .await
    .unwrap()
    .unwrap();
    let info: serde_json::Value = serde_json::from_str(&registration).unwrap();
    let addr: std::net::SocketAddr = info["address"].as_str().unwrap().parse().unwrap();
    assert!(addr.ip().is_loopback());
    let key = info["key"].as_str().unwrap();
    let url = format!("http://{addr}/status");
    let http = tsunagi_ai::http_client()
        .unwrap()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    assert_eq!(http.get(&url).send().await.unwrap().status(), 401);
    for (exit, expected) in [(0, CliStatus::SignedIn), (1, CliStatus::LoginRequired)] {
        cli(dir.path(), "codex-cli 1.0", exit);
        let res = http.get(&url).bearer_auth(key).send().await.unwrap();
        assert_eq!(res.status(), 200);
        assert_eq!(res.json::<CliStatus>().await.unwrap(), expected);
    }
    child.kill().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn npm_style_launcher_can_find_its_interpreter_without_a_shell_profile() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let interpreter = dir.path().join("tsunagi-test-node");
    let launcher = dir.path().join("codex");
    std::fs::write(&launcher, "#!/usr/bin/env tsunagi-test-node\n").unwrap();
    std::fs::write(&interpreter, "#!/bin/sh\ncase \"$2 $3\" in\n'--version ') echo 'codex-cli 1.0';;\n'login status') exit 0;;\n*) exit 90;;\nesac\n").unwrap();
    for path in [&launcher, &interpreter] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    assert_eq!(inspect(&launcher).await, CliStatus::SignedIn);
}
