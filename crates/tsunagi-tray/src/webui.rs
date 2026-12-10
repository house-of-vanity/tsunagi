//! The only owner of the bundled WebUI. Reading its state never launches anything.
mod browser;
mod process;
#[cfg(test)]
#[path = "webui/profile_switch_test.rs"]
mod profile_switch_test;
mod runtime;
pub(crate) const SUPPORTED: bool = cfg!(any(windows, target_os = "linux"));
use fs4::FileExt;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) enum Status {
    #[default]
    Idle,
    Starting,
    Ready(String),
    Failed(String),
    PreparingRuntime,
    Restarting,
    Stopping,
}
fn root() -> Result<PathBuf, String> {
    std::env::var_os("TSUNAGI_WEBUI_DIR")
        .map(PathBuf::from)
        .or_else(|| {
            directories::ProjectDirs::from("cy", "hexor", "Tsunagi")
                .map(|d| d.data_local_dir().join("webui"))
        })
        .ok_or("Cannot find local WebUI data directory".into())
}
fn dir(agent: &str, network: &str) -> Result<PathBuf, String> {
    let _: tsunagi::iroh_types::EndpointId = agent.parse().map_err(|_| "Invalid agent identity")?;
    if let Some(profile) = network.strip_prefix("profile.") {
        let p: tsunagi::iroh_types::EndpointId =
            profile.parse().map_err(|_| "Invalid profile identity")?;
        return Ok(root()?.join("profiles").join(agent).join(p.to_string()));
    }
    let _: tsunagi::NetworkId = network.parse().map_err(|_| "Invalid network identity")?;
    Ok(root()?.join("networks").join(agent).join(network))
}
fn control_dir(agent: &str, scope: &str) -> Result<PathBuf, String> {
    let data = dir(agent, scope)?;
    if scope.starts_with("profile.") {
        return Ok(data.parent().ok_or("Missing device directory")?.to_owned());
    }
    Ok(data)
}
fn lockfile(path: &Path) -> Result<File, String> {
    OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| e.to_string())
}
fn state(path: &Path, status: &Status) -> Result<(), String> {
    fs::write(
        path.join("status.json"),
        serde_json::to_vec(status).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())
}
pub(crate) fn status(agent: &str, n: &str) -> Status {
    let Ok(path) = control_dir(agent, n) else {
        return Status::Idle;
    };
    status_at(&path)
}

fn exclusively_held(lock: &Path) -> bool {
    let Ok(file) = File::open(lock) else {
        return false;
    };
    matches!(
        FileExt::try_lock_shared(&file),
        Err(fs4::TryLockError::WouldBlock)
    )
}

fn status_at(path: &Path) -> Status {
    let running = exclusively_held(&path.join("owner.lock"));
    let stored = fs::read(path.join("status.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Status>(&b).ok());
    match (running, stored) {
        (true, _)
            if session(path).is_ok_and(|s| stop_file(path, &s).is_file())
                && exclusively_held(&path.join("managed.lock")) =>
        {
            Status::Stopping
        }
        (true, Some(Status::Ready(_)))
            if generation(path).is_ok_and(|g| restart_file(path, &g).exists()) =>
        {
            Status::Restarting
        }
        (true, Some(s)) => s,
        (true, None) => Status::Starting,
        (false, Some(Status::Failed(e))) => Status::Failed(e),
        _ => Status::Idle,
    }
}
fn generation(path: &Path) -> Result<String, String> {
    read_token(path, "generation")
}
fn session(path: &Path) -> Result<String, String> {
    read_token(path, "session")
}
fn read_token(path: &Path, file: &str) -> Result<String, String> {
    let g = fs::read_to_string(path.join(file)).map_err(|e| e.to_string())?;
    if g.len() != 32 || !g.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("Invalid WebUI generation".into());
    }
    Ok(g)
}
fn publish_generation(path: &Path) -> Result<String, String> {
    write_token(path, "generation")
}
fn new_session(path: &Path) -> Result<String, String> {
    write_token(path, "session")
}
fn write_token(path: &Path, file: &str) -> Result<String, String> {
    let g = hex::encode(rand::random::<[u8; 16]>());
    fs::write(path.join(file), &g).map_err(|e| e.to_string())?;
    Ok(g)
}
fn restart_file(path: &Path, g: &str) -> PathBuf {
    path.join(format!("restart-{g}"))
}
fn request_restart(path: &Path) -> Result<(), String> {
    let g = generation(path)?;
    match status_at(path) {
        Status::Restarting => return Ok(()),
        Status::Ready(_) => {}
        _ => return Err("Open WebUI is not running".into()),
    }
    signal(restart_file(path, &g))
}
fn stop_file(path: &Path, session: &str) -> PathBuf {
    path.join(format!("stop-{session}"))
}
fn request_stop(path: &Path) -> Result<(), String> {
    let s = session(path)?;
    match status_at(path) {
        Status::Idle | Status::Failed(_) | Status::Stopping => Ok(()),
        _ => signal(stop_file(path, &s)),
    }
}
fn signal(signal: PathBuf) -> Result<(), String> {
    match File::create_new(signal) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}
pub(crate) fn restart(agent: &str, network: &str) -> Result<(), String> {
    request_restart(&control_dir(agent, network)?)
}
pub(crate) async fn stop(agent: &str, network: &str) -> Result<(), String> {
    let path = control_dir(agent, network)?;
    if matches!(status_at(&path), Status::Idle | Status::Failed(_)) {
        return Ok(());
    }
    if exclusively_held(&path.join("managed.lock")) {
        return request_stop(&path);
    }
    // Older supervisors have no stop command. Only an explicit user stop may
    // look for the exact legacy launch script, state directory and parent.
    let runtime = runtime::resolve()?;
    let mut cmd = std::process::Command::new(runtime.python);
    background(&mut cmd);
    let output = tokio::process::Command::from(cmd)
        .args(["-I", "-c", include_str!("webui/stop_legacy.py")])
        .arg(runtime.packages)
        .arg(&path)
        .args([agent, network])
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_owned());
    }
    let guard = lockfile(&path.join("owner.lock"))?;
    if FileExt::try_lock(&guard).is_ok() {
        state(&path, &Status::Idle)?;
    }
    Ok(())
}
fn take_restart(path: &Path, g: &str) -> Result<bool, String> {
    let signal = restart_file(path, g);
    if !signal.exists() {
        return Ok(false);
    }
    state(path, &Status::Restarting)?;
    fs::remove_file(signal).map_err(|e| e.to_string())?;
    Ok(true)
}
pub(crate) fn background(cmd: &mut std::process::Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    #[cfg(not(windows))]
    let _ = cmd;
}
pub(crate) fn start(agent: &str, network: &str) -> Result<(), String> {
    if std::env::args_os().any(|a| a == crate::TRAY_WINDOW_ARG) {
        use std::io::Write;
        dir(agent, network)?;
        return writeln!(std::io::stdout().lock(), "webui-start {agent} {network}")
            .map_err(|e| format!("Cannot reach the tray process: {e}"));
    }
    start_owned(agent, network)
}

/// Only a window spawned by this tray has the write end of this pipe. Closing
/// the window ends the reader, while each server remains in the tray process.
pub(crate) fn read_requests(pipe: impl std::io::Read, open_chat: impl Fn()) {
    use std::io::{BufRead, BufReader, Read};
    let mut pipe = BufReader::new(pipe);
    loop {
        let mut line = String::new();
        if (&mut pipe).take(160).read_line(&mut line).is_err() || !line.ends_with('\n') {
            break;
        }
        if line.trim_end() == "chat-open" {
            open_chat();
            continue;
        }
        let Some((agent, network)) = line
            .trim_end()
            .strip_prefix("webui-start ")
            .and_then(|s| s.split_once(' '))
        else {
            continue;
        };
        if let Err(e) = start_owned(agent, network) {
            tracing::warn!("Cannot start Open WebUI: {e}");
        }
    }
}

// A legacy supervisor holds only owner.lock. A live capability lock prevents a
// stale session file left by a crashed new tray from identifying a legacy owner.
struct Ownership {
    _managed: File,
    _network: File,
}

fn acquire(path: &Path) -> Result<Option<Ownership>, String> {
    let guard = lockfile(&path.join("owner.lock"))?;
    match FileExt::try_lock(&guard) {
        Ok(()) => {
            let managed = lockfile(&path.join("managed.lock"))?;
            FileExt::lock(&managed).map_err(|e| e.to_string())?;
            state(path, &Status::Starting)?;
            Ok(Some(Ownership {
                _managed: managed,
                _network: guard,
            }))
        }
        Err(fs4::TryLockError::WouldBlock) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

fn start_owned(agent: &str, n: &str) -> Result<(), String> {
    if !SUPPORTED {
        return Err("Open WebUI is available on Windows and Linux".into());
    }
    let path = control_dir(agent, n)?;
    fs::create_dir_all(&path).map_err(|e| e.to_string())?;
    tsunagi::storage::restrict_dir_permissions(&path).map_err(|e| e.to_string())?;
    let Some(guard) = acquire(&path)? else {
        return Ok(());
    };
    let session = new_session(&path)?;
    let stop = stop_file(&path, &session);
    let (agent, n) = (agent.to_owned(), n.to_owned());
    std::thread::Builder::new()
        .name("webui".into())
        .spawn(move || {
            let _guard = guard;
            let result = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())
                .and_then(|rt| {
                    state(&path, &Status::PreparingRuntime)?;
                    let socket = crate::agent::resolve_socket();
                    rt.block_on(run(&path, &agent, &n, &stop, &socket, runtime::resolve()?))
                });
            let _ = state(
                &path,
                &match &result {
                    Ok(()) => Status::Idle,
                    Err(e) => Status::Failed(e.clone()),
                },
            );
            let _ = fs::remove_file(stop);
            let _ = fs::remove_file(path.join("session"));
        })
        .map(|_| ())
        .map_err(|e| e.to_string())
}

async fn until_stopped(signal: &Path) {
    while !signal.is_file() {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
async fn run(
    path: &Path,
    agent: &str,
    n: &str,
    stop: &Path,
    socket: &Path,
    runtime: runtime::Runtime,
) -> Result<(), String> {
    let network = if n.starts_with("profile.") {
        None
    } else {
        Some(n.parse().map_err(|_| "Invalid network ID")?)
    };
    let browser = if network.is_none() {
        Some(browser::Browser::listen(path).await?)
    } else {
        None
    };
    let mut previous_port = 0;
    while !stop.exists() {
        let server = tokio::select! {
            biased;
            () = until_stopped(stop) => break,
            result = prepare(socket, agent, network) => result?,
        };
        let (data, _profile_guard) = if browser.is_some() {
            let data = path.join(server.profile.to_string());
            fs::create_dir_all(&data).map_err(|e| e.to_string())?;
            // Older trays supervise this directory directly. Keep their lock
            // while using its database and outbox, including during shutdown.
            let guard = acquire(&data)?
                .ok_or("Another tray is using this profile's Open WebUI. Stop it and retry.")?;
            (data, Some(guard))
        } else {
            (path.to_owned(), None)
        };
        let restart = server
            .serve(path, &data, previous_port, stop, browser.as_ref(), &runtime)
            .await?;
        if browser.is_none() {
            match restart {
                Some(port) => previous_port = port,
                None => break,
            }
        }
    }
    Ok(())
}
async fn prepare(
    socket: &Path,
    agent: &str,
    network: Option<tsunagi::NetworkId>,
) -> Result<Server, String> {
    let owner = if let Some(net) = network {
        let owner = tsunagi::ipc::network_owner(socket, net)
            .await
            .map_err(|e| e.to_string())?
            .ok_or("Network is no longer enabled")?;
        if owner.0.to_string() != agent {
            return Err("Agent identity changed".into());
        }
        Some(owner)
    } else {
        None
    };
    let scope = network.map(|n| n.to_string());
    let snapshot = tsunagi::ipc::ai(
        socket,
        scope.as_deref().unwrap_or("profile"),
        r#"{"action":"workspace"}"#.into(),
    )
    .await
    .map_err(|e| e.to_string())?;
    let snapshot: tsunagi_ai::Snapshot =
        serde_json::from_str(&snapshot).map_err(|_| "Invalid network catalog")?;
    if snapshot.device != agent {
        return Err("Agent identity changed".into());
    }
    Ok(Server {
        socket: socket.to_owned(),
        network,
        owner,
        gateway: snapshot.gateway,
        profile: snapshot
            .profile
            .parse()
            .map_err(|_| "Invalid profile identity")?,
        owner_key: snapshot
            .workspace_key
            .ok_or("Profile gateway authorization unavailable")?,
    })
}
struct Server {
    socket: PathBuf,
    network: Option<tsunagi::NetworkId>,
    owner: Option<(tsunagi::iroh_types::EndpointId, u32)>,
    gateway: String,
    profile: tsunagi::iroh_types::EndpointId,
    owner_key: String,
}
impl Server {
    async fn serve(
        &self,
        path: &Path,
        data: &Path,
        previous_port: u16,
        stop: &Path,
        browser: Option<&browser::Browser>,
        runtime: &runtime::Runtime,
    ) -> Result<Option<u16>, String> {
        state(path, &Status::Starting)?;
        let script = data.join("launch.py");
        fs::write(
            data.join("owner_pipe.py"),
            include_str!("webui/owner_pipe.py"),
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            data.join("client_tools.py"),
            include_str!("webui/client_tools.py"),
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            data.join("chat_sync.py"),
            include_str!("webui/chat_sync.py"),
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            data.join("model_picker.js"),
            include_str!("webui/model_picker.js"),
        )
        .map_err(|e| e.to_string())?;
        fs::write(&script, include_str!("webui.py")).map_err(|e| e.to_string())?;
        let port_file = data.join("port");
        fs::write(&port_file, "").map_err(|e| e.to_string())?;
        let nonce = hex::encode(rand::random::<[u8; 32]>());
        let mut cmd = std::process::Command::new(&runtime.python);
        let log = File::create(data.join("startup.log")).map_err(|e| e.to_string())?;
        cmd.env("TSUNAGI_PROFILE", self.profile.to_string())
            .env("TSUNAGI_WORKSPACE_TOKEN", &self.owner_key);
        cmd.arg("-I");
        if let Some(browser) = browser {
            fs::write(
                data.join("profile_origin.py"),
                include_str!("webui/profile_origin.py"),
            )
            .map_err(|e| e.to_string())?;
            cmd.env("TSUNAGI_BROWSER_PORT", browser.port.to_string())
                .args([
                    "-X",
                    &format!("pycache_prefix={}", path.join("bytecode").display()),
                ]);
        } else {
            cmd.env_remove("TSUNAGI_BROWSER_PORT").arg("-B");
        }
        cmd.arg(script)
            .arg(&runtime.packages)
            .arg(data)
            .arg(&self.gateway)
            .arg(previous_port.to_string())
            .current_dir(data)
            .stdout(Stdio::null())
            .stderr(Stdio::from(log));
        let mut worker = process::Worker::spawn(cmd, &nonce)
            .await
            .map_err(|e| format!("Cannot start managed Open WebUI Python: {e}"))?;
        let http = tsunagi_ai::http_client()?
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .map_err(|e| e.to_string())?;
        let result = tokio::select! {
            biased;
            () = until_stopped(stop) => Ok(None),
            () = self.session_ended(&http) => Ok(None),
            result = Self::observe(path, &port_file, &nonce, &mut worker.child, browser, &http) => result,
        };
        if let Some(browser) = browser {
            browser.route(None);
            if !stop.exists() && result.is_ok() {
                state(path, &Status::Restarting)?;
            }
        }
        // Keep the lock until the worker has exited and its port is released.
        worker.shutdown().await.map_err(|e| e.to_string())?;
        result
    }
    async fn observe(
        path: &Path,
        port_file: &Path,
        nonce: &str,
        child: &mut tokio::process::Child,
        browser: Option<&browser::Browser>,
        http: &reqwest::Client,
    ) -> Result<Option<u16>, String> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(150);
        let (port, generation) = loop {
            if let Some(code) = child.try_wait().map_err(|e| e.to_string())? {
                return Err(format!(
                    "Open WebUI exited ({code}). See {}",
                    port_file.with_file_name("startup.log").display()
                ));
            }
            if tokio::time::Instant::now() > deadline {
                return Err("Open WebUI readiness check timed out".into());
            }
            if let Some(port) = fs::read_to_string(port_file)
                .ok()
                .and_then(|p| p.trim().parse::<u16>().ok())
            {
                let url = format!("http://127.0.0.1:{port}");
                if http
                    .get(format!("{url}/tsunagi/ready"))
                    .bearer_auth(nonce)
                    .send()
                    .await
                    .is_ok_and(|r| r.status().is_success())
                {
                    let generation = publish_generation(path)?;
                    let url = if let Some(browser) = browser {
                        browser.route(Some(port));
                        format!("http://127.0.0.1:{}", browser.port)
                    } else {
                        url
                    };
                    state(path, &Status::Ready(url))?;
                    break (port, generation);
                }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        };
        loop {
            tokio::select! {
                result=child.wait()=>return Err(format!("Open WebUI exited ({})",result.map_err(|e|e.to_string())?)),
                _=tokio::time::sleep(Duration::from_millis(350))=>{
                    if take_restart(path,&generation)? {
                        return Ok(Some(port));
                    }
                },
            }
        }
    }

    async fn session_ended(&self, http: &reqwest::Client) {
        let mut poll = tokio::time::interval(if self.network.is_some() {
            Duration::from_secs(3)
        } else {
            Duration::from_millis(750)
        });
        let mut last_seen = tokio::time::Instant::now();
        loop {
            poll.tick().await;
            if let Some(n) = self.network {
                match tsunagi::ipc::network_owner(&self.socket, n).await {
                    Ok(owner) if owner != self.owner => break,
                    Err(_) if last_seen.elapsed() >= Duration::from_secs(12) => break,
                    _ => {}
                }
            }
            match http
                .get(format!("{}/session", self.gateway))
                .bearer_auth(&self.owner_key)
                .send()
                .await
            {
                Ok(r) if r.status().is_success() => last_seen = tokio::time::Instant::now(),
                Ok(_) => break,
                Err(_) if last_seen.elapsed() >= Duration::from_secs(12) => break,
                Err(_) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn restart_is_scoped_to_the_live_generation_and_duplicate_clicks_coalesce() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path();
        assert!(request_restart(path).is_err());
        let guard = acquire(path).unwrap().unwrap();
        let generation = publish_generation(path).unwrap();
        state(path, &Status::Ready("http://127.0.0.1:31000".into())).unwrap();
        request_restart(path).unwrap();
        request_restart(path).unwrap();
        assert!(matches!(status_at(path), Status::Restarting));
        assert!(take_restart(path, &generation).unwrap());
        assert!(!take_restart(path, &generation).unwrap());
        let next = publish_generation(path).unwrap();
        assert_ne!(generation, next);
        assert!(acquire(path).unwrap().is_none());
        drop(guard);
        assert!(matches!(status_at(path), Status::Idle));
    }

    #[test]
    fn stop_is_per_session_and_wins_over_a_pending_restart() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path();
        let owner = acquire(path).unwrap().unwrap();
        let session = new_session(path).unwrap();
        publish_generation(path).unwrap();
        state(path, &Status::Ready("http://127.0.0.1:31000".into())).unwrap();
        request_restart(path).unwrap();
        request_stop(path).unwrap();
        request_stop(path).unwrap();
        assert!(matches!(status_at(path), Status::Stopping));
        assert!(request_restart(path).is_err());
        drop(owner);
        let _next_owner = acquire(path).unwrap().unwrap();
        let next = new_session(path).unwrap();
        assert_ne!(session, next);
        assert!(!stop_file(path, &next).exists());
        assert!(matches!(status_at(path), Status::Starting));
    }

    #[test]
    fn a_legacy_owner_ignores_a_stale_managed_session_after_a_crash() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path();
        let owner = acquire(path).unwrap().unwrap();
        new_session(path).unwrap();
        request_stop(path).unwrap();
        drop(owner);
        let legacy = lockfile(&path.join("owner.lock")).unwrap();
        FileExt::try_lock(&legacy).unwrap();
        state(path, &Status::Ready("http://127.0.0.1:31000".into())).unwrap();
        assert!(matches!(status_at(path), Status::Ready(_)));
    }

    #[test]
    fn observing_a_network_never_starts_it_and_only_a_live_owner_can_be_ready() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("network");
        assert!(matches!(status_at(&path), Status::Idle));
        assert!(!path.exists());
        fs::create_dir(&path).unwrap();
        let owner = acquire(&path).unwrap().unwrap();
        assert!(matches!(status_at(&path), Status::Starting));
        assert!(acquire(&path).unwrap().is_none());
        state(&path, &Status::Ready("http://127.0.0.1:31000".into())).unwrap();
        assert!(matches!(status_at(&path), Status::Ready(_)));
        drop(owner);
        assert!(matches!(status_at(&path), Status::Idle));
        let owner = acquire(&path).unwrap().unwrap();
        state(&path, &Status::Failed("startup failed".into())).unwrap();
        drop(owner);
        assert!(matches!(status_at(&path), Status::Failed(e) if e == "startup failed"));
        let _retry = acquire(&path).unwrap().unwrap();
        assert!(matches!(status_at(&path), Status::Starting));
        let other = tmp.path().join("second");
        fs::create_dir(&other).unwrap();
        assert!(acquire(&other).unwrap().is_some());
    }
}
