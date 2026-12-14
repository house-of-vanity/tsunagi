//! Real CLI processes, real IPC, handshakes and storage; no GUI or OS network changes.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use serde_json::Value;
use std::{
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::Duration,
};
use tsunagi::ipc;

struct Running {
    child: Child,
    dir: tempfile::TempDir,
}
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Running {
    fn socket(&self) -> PathBuf {
        ipc::control_socket_path(&self.dir.path().join("state"))
    }
    fn raw(&self, args: &[&str]) -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_tsng"))
            .args(args)
            .arg("--state-dir")
            .arg(self.dir.path().join("state"))
            .arg("--cache-dir")
            .arg(self.dir.path().join("cache"))
            .output()
            .unwrap()
    }
    fn json(&self, args: &[&str]) -> Value {
        let mut args = args.to_vec();
        args.push("--json");
        let out = self.raw(&args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }
    async fn start(peer: Option<&str>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_tsng"));
        command
            .args([
                "up",
                "--reach",
                "local",
                "--no-tun",
                "--no-dns",
                "--bind",
                "127.0.0.1:0",
                "--protocol",
                "none",
                "--log",
                "error",
                "--status-interval",
                "0",
            ])
            .arg("--state-dir")
            .arg(dir.path().join("state"))
            .arg("--cache-dir")
            .arg(dir.path().join("cache"))
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        for protocol in tsunagi_runtime::PROTOCOLS
            .iter()
            .filter(|p| p.options.iter().any(|o| o.key == "port"))
        {
            command
                .arg("--protocol-option")
                .arg(format!("{}:port=0", protocol.name));
        }
        if let Some(peer) = peer {
            command.args(["--peer", peer]);
        }
        let mut this = Self {
            child: command.spawn().unwrap(),
            dir,
        };
        tokio::time::timeout(Duration::from_secs(30), async {
            while !ipc::is_serving(this.socket()).await {
                assert!(
                    this.child.try_wait().unwrap().is_none(),
                    "Agent exited during startup"
                );
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap();
        this
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_manages_profiles_endpoints_api_and_sync_membership() {
    let a = Running::start(None).await;
    let state = ipc::request_status(a.socket()).await.unwrap();
    let bootstrap = format!("{}@{}", state.endpoint_id, state.bound_sockets[0]);
    let b = Running::start(Some(&bootstrap)).await;
    for node in [&a, &b] {
        let output = node.raw(&[
            "join",
            "--network",
            "admin-test",
            "--secret",
            "admin-test-secret",
        ]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let initial = a.json(&["profile"]);
    let renamed = a.json(&[
        "profile",
        "rename",
        initial["active"].as_str().unwrap(),
        "Personal",
    ]);
    assert_eq!(renamed["active"], initial["active"]);
    assert_eq!(renamed["entries"][0]["name"], "Personal");
    assert_eq!(initial["entries"].as_array().unwrap().len(), 1);
    let view = a.json(&["ai", "add", "Local", "--url", "http://127.0.0.1:9/v1"]);
    let id = view["mine"][0]["id"].as_str().unwrap();
    assert!(view["local_api"].is_null());
    let enabled = a.json(&["ai", "api", "enable", "Local"]);
    let url = enabled["mine"][0]["api_url"].as_str().unwrap().to_owned();
    assert!(url.contains("/api/local-"));
    let renamed = a.json(&["ai", "edit", id, "--name", "Renamed"]);
    assert_eq!(renamed["mine"][0]["api_url"], url);
    a.json(&["ai", "add", "Renamed", "--url", "http://127.0.0.1:9/v1"]);
    assert!(!a.raw(&["ai", "remove", "Renamed"]).status.success());
    assert_eq!(a.json(&["ai"])["mine"].as_array().unwrap().len(), 2);
    let shared = a.json(&["ai", "share", id, "--network", "admin-test"]);
    assert_eq!(
        shared["mine"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id)
            .unwrap()["publications"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    a.json(&["ai", "unshare", id, "--network", "admin-test"]);
    let disabled = a.json(&["ai", "api", "disable", id]);
    assert!(disabled["local_api"].is_null());
    a.json(&["profile", "create", "Work"]);
    a.json(&["profile", "select", "Work"]);
    assert!(a.json(&["ai"])["mine"].as_array().unwrap().is_empty());
    a.json(&["profile", "select", initial["active"].as_str().unwrap()]);
    assert_eq!(
        a.json(&["ai", "api", "enable", id])["mine"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id)
            .unwrap()["api_url"],
        url
    );
    a.json(&["ai", "remove", id]);
    tokio::time::timeout(Duration::from_secs(30), async {
        while a.json(&["group"])["candidates"]
            .as_array()
            .unwrap()
            .is_empty()
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    let code = a.json(&["group", "code"]);
    assert!(a.json(&["group"])["code"].is_null());
    // Code serialization is owner-local; no database editing or extra agent is involved.
    b.json(&["group", "join", code["code"][0].as_str().unwrap()]);
    let invitation = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let view = a.json(&["group"]);
            if let Some(invite) = view["invites"]
                .as_array()
                .unwrap()
                .iter()
                .find(|i| i["incoming"] == true)
            {
                break invite.clone();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    a.json(&[
        "group",
        "accept",
        invitation["device"]["id"].as_str().unwrap(),
    ]);
    tokio::time::timeout(Duration::from_secs(30), async {
        while b.json(&["group"])["members"].as_array().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    b.json(&["group", "leave"]);
    assert!(
        b.json(&["group"])["members"]
            .as_array()
            .unwrap()
            .iter()
            .all(|d| d["id"] != state.endpoint_id)
    );
}
