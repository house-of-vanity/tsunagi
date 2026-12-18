#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;
use std::io::Read;

#[test]
fn move_requests_only_restart_their_own_ready_profile() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a");
    let b = dir.path().join("b");
    fs::write(a.with_extension("move"), []).unwrap();
    assert!(move_requested(&a, &Readiness::Ready));
    assert!(!move_requested(&a, &Readiness::Pending));
    assert!(!move_requested(&b, &Readiness::Ready));
    fs::rename(a.with_extension("move"), a.with_extension("moving")).unwrap();
    assert!(!move_requested(&a, &Readiness::Ready));
}

#[test]
fn healthy_checks_reset_the_grace_period_after_a_long_running_session() {
    let now = std::time::Instant::now();
    let mut grace = HealthWindow(now - Duration::from_secs(3600));
    assert!(!grace.pending(now));
    grace.healthy(now);
    assert!(grace.pending(now + Duration::from_secs(5)));
    assert!(!grace.pending(now + Duration::from_secs(301)));
}

#[test]
fn library_identity_is_stable_across_transport_key_changes() {
    let dir = tempfile::tempdir().unwrap();
    let (key, library) = auth::preview_identity(dir.path()).unwrap();
    assert!(*key != library);
    fs::remove_file(dir.path().join("preview.key")).unwrap();
    let (new_key, same) = auth::preview_identity(dir.path()).unwrap();
    assert!(*key != *new_key && same == library);
    fs::write(dir.path().join("library.id"), [3; 7]).unwrap();
    assert!(auth::preview_identity(dir.path()).is_err());
}

#[test]
fn preview_identity_survives_restarts_and_never_resets_a_damaged_key() {
    let root = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let first = auth::preview_key(root.path()).unwrap();
    assert!(*first == *auth::preview_key(root.path()).unwrap());
    assert!(*first != *auth::preview_key(other.path()).unwrap());
    for len in [0, 31, 33] {
        let path = root.path().join("preview.key");
        fs::write(&path, vec![1; len]).unwrap();
        assert!(auth::preview_key(root.path()).is_err());
        assert_eq!(fs::metadata(path).unwrap().len(), len as u64);
    }
}

#[test]
fn malformed_forged_and_replayed_responses_are_rejected() {
    let first = auth::Request::new(&[1; 32], [2; 32], 32111, "desktop").unwrap();
    assert!(first.open("bad").is_none());
    assert!(first.open(&"ab".repeat(48)).is_none());
    let second = auth::Request::new(&[1; 32], [2; 32], 32111, "desktop").unwrap();
    assert_ne!(first.json, second.json);
}

const MANIFEST: &str = r#"{"ref":"v4.0.0-rc.0","commit":"a703878dd77033f004c065951ab13622e35190bf","entry":"launch.cjs"}"#;

#[test]
fn only_one_tray_can_supervise_the_library_directory() {
    let dir = tempfile::tempdir().unwrap();
    let load = || {
        Supervisor::new(
            Bundle {
                root: dir.path().into(),
                reference: "test".into(),
            },
            dir.path().into(),
        )
    };
    let first = load().unwrap();
    assert!(load().is_err());
    drop(first);
    assert!(load().is_ok());
}

#[test]
fn rejects_partial_manifest_and_arbitrary_entrypoint() {
    let dir = tempfile::tempdir().unwrap();
    let load = || Bundle::load(dir.path().into());
    let manifest = dir.path().join("manifest.json");
    std::fs::write(&manifest, MANIFEST).unwrap();
    assert!(load().is_err());
    std::fs::write(dir.path().join("node.exe"), []).unwrap();
    std::fs::write(dir.path().join("launch.cjs"), []).unwrap();
    assert_eq!(load().unwrap().reference, "v4.0.0-rc.0");
    for invalid in [
        MANIFEST.replace("launch.cjs", "../launch.cjs"),
        MANIFEST.replace("a703", "XXXX"),
        "x".repeat(8193),
    ] {
        std::fs::write(&manifest, invalid).unwrap();
        assert!(load().is_err());
    }
}

#[test]
fn unscoped_database_stays_bound_to_the_first_profile() {
    let dir = tempfile::tempdir().unwrap();
    let profile = [3; 32];
    assert!(pin_database(dir.path(), profile).is_ok());
    assert!(pin_database(dir.path(), [7; 32]).is_err());
    assert!(pin_database(dir.path(), profile).is_ok());
    std::fs::write(dir.path().join("default-profile"), []).unwrap();
    assert!(pin_database(dir.path(), profile).is_err());
}

#[tokio::test]
async fn readiness_checks_real_loopback_and_rejects_bad_json_redirects_and_maintenance() {
    for (status, body, ready) in [
        ("200 OK", r#"{"res":"pong"}"#, true),
        ("200 OK", r#"{"res":"wrong"}"#, false),
        ("200 OK", "another application", false),
        ("503 Unavailable", r#"{"res":"pong"}"#, false),
        ("302 Found", r#"{"res":"pong"}"#, false),
        ("200 OK", "maintenance", false),
        ("200 OK", "setup", false),
    ] {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            let deadline = Instant::now() + Duration::from_secs(3);
            for _ in 0..if ready || matches!(body, "maintenance" | "setup") {
                2
            } else {
                1
            } {
                let mut client = loop {
                    match listener.accept() {
                        Ok((client, _)) => break client,
                        Err(e)
                            if e.kind() == io::ErrorKind::WouldBlock
                                && Instant::now() < deadline =>
                        {
                            std::thread::sleep(Duration::from_millis(5))
                        }
                        Err(e) => panic!("missing local health probe: {e}"),
                    }
                };
                client.set_nonblocking(false).unwrap();
                client
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut buf = [0; 2048];
                let count = client.read(&mut buf).unwrap();
                let request = String::from_utf8_lossy(&buf[..count]);
                let content = if request.starts_with("GET /api/server/config ") {
                    if ready {
                        r#"{"maintenanceMode":false,"isInitialized":true}"#
                    } else if body == "setup" {
                        r#"{"maintenanceMode":false,"isInitialized":false}"#
                    } else {
                        r#"{"maintenanceMode":true,"isInitialized":true}"#
                    }
                } else {
                    assert!(request.starts_with("GET /api/server/ping "));
                    if matches!(body, "maintenance" | "setup") {
                        r#"{"res":"pong"}"#
                    } else {
                        body
                    }
                };
                write!(
                    client,
                    "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{content}",
                    content.len()
                )
                .unwrap();
            }
        });
        assert_eq!(probe(port).await == Readiness::Ready, ready);
        server.join().unwrap();
    }
}

#[cfg(windows)]
#[tokio::test]
#[ignore = "requires RENSHI_TEST_NODE pointing at a local Windows node.exe"]
async fn launch_waits_for_job_and_closes_the_child_on_stop() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::copy(
        std::env::var_os("RENSHI_TEST_NODE").unwrap(),
        root.join("node.exe"),
    )
    .unwrap();
    std::fs::write(root.join("manifest.json"), MANIFEST).unwrap();
    std::fs::write(
        root.join("login.mjs"),
        include_bytes!("../immich/login.mjs"),
    )
    .unwrap();
    std::fs::write(
        root.join("storage.mjs"),
        include_bytes!("../immich/storage.mjs"),
    )
    .unwrap();
    std::fs::write(
        root.join("sources.mjs"),
        include_bytes!("../immich/sources.mjs"),
    )
    .unwrap();
    std::fs::write(root.join("launch.cjs"), r#"
const env = process.env;
if (env.IMMICH_HOST !== "127.0.0.1" || env.RENSHI_WAIT_FOR_START !== "1" ||
    env.DB_URL !== "postgresql://test@localhost/test" || !env.RENSHI_DATA_DIR.endsWith(env.RENSHI_PROFILE)) process.exit(1);
process.stdin.once("data", async (line) => {
    if (line.toString() !== "start\n") process.exit(2);
    const {Login} = await import('./login.mjs');
    const {prepareStorage} = await import('./storage.mjs');
    await prepareStorage(env.RENSHI_DATA_DIR);
    const login = new Login(Buffer.from(env.RENSHI_AUTH_KEY, 'hex'), env.RENSHI_PROFILE, env.IMMICH_PORT);
    require("node:http").createServer(async (req, res) => {
        if (req.url === '/api/auth/renshi') {
            let body = '';
            for await (const part of req) body+=part;
            const sealed=await login.request(null, JSON.parse(body));
            res.end(JSON.stringify(sealed));
            return;
        }
        res.end(JSON.stringify(req.url.endsWith('/ping') ? {res:"pong"} : {maintenanceMode:false,isInitialized:true}));
    }).listen(Number(env.IMMICH_PORT), env.IMMICH_HOST);
});
process.stdin.on("end", () => {require("fs").writeFileSync("stopped","ok");process.exit(0)});
"#).unwrap();
    let bundle = Bundle::load(root.into()).unwrap();
    let mut process = Process::launch(
        &bundle,
        root,
        [1; 32],
        "postgresql://test@localhost/test",
        &[2; 32],
        None,
    )
    .unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while probe(process.port).await != Readiness::Ready {
            assert!(process.child.try_wait().unwrap().is_none());
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    let port = process.port;
    let ticket = auth::login(&process.key, [1; 32], port, "desktop")
        .await
        .unwrap();
    assert_eq!(ticket.len(), 64);
    assert!(ticket.bytes().all(|c| c.is_ascii_hexdigit()));
    drop(process);
    assert_eq!(std::fs::read(root.join("stopped")).unwrap(), b"ok");
    assert_ne!(probe(port).await, Readiness::Ready);
    let dest = tempfile::tempdir().unwrap();
    let data = root.join(hex::encode([1; 32]));
    let media = data.join("library");
    fs::create_dir_all(&media).unwrap();
    fs::write(media.join("sample"), b"original").unwrap();
    fs::write(
        data.with_extension("move"),
        serde_json::to_vec(&serde_json::json!({
            "kind":"media","source":media,"target":dest.path()
        }))
        .unwrap(),
    )
    .unwrap();
    let mut restarted = Process::launch(
        &bundle,
        root,
        [1; 32],
        "postgresql://test@localhost/test",
        &[2; 32],
        Some(port),
    )
    .unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while probe(port).await != Readiness::Ready {
            assert!(restarted.child.try_wait().unwrap().is_none());
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(fs::read(dest.path().join("sample")).unwrap(), b"original");
    assert_eq!(fs::read(media.join("sample")).unwrap(), b"original");
}
