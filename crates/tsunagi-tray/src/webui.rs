//! The only owner of the bundled WebUI. Reading its state never launches anything.
use fs4::FileExt;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

#[cfg(windows)]
const VERSION: &str = "open-webui-0.14.0-py3.12.16-1";
#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) enum Status {
    #[default]
    Idle,
    Starting,
    Ready(String),
    Failed(String),
    PreparingRuntime,
    Restarting,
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
    let _: tsunagi::NetworkId = network.parse().map_err(|_| "Invalid network identity")?;
    Ok(root()?.join("networks").join(agent).join(network))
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
    let Ok(path) = dir(agent, n) else {
        return Status::Idle;
    };
    status_at(&path)
}

fn status_at(path: &Path) -> Status {
    let Ok(file) = File::open(path.join("owner.lock")) else {
        return Status::Idle;
    };
    let running = matches!(
        FileExt::try_lock_shared(&file),
        Err(fs4::TryLockError::WouldBlock)
    );
    let stored = fs::read(path.join("status.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Status>(&b).ok());
    match (running, stored) {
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
    let g = fs::read_to_string(path.join("generation"))
        .map_err(|_| "This running instance predates restart support".to_string())?;
    if g.len() != 32 || !g.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("Invalid WebUI generation".into());
    }
    Ok(g)
}
fn publish_generation(path: &Path) -> Result<String, String> {
    let g = hex::encode(rand::random::<[u8; 16]>());
    fs::write(path.join("generation"), &g).map_err(|e| e.to_string())?;
    Ok(g)
}
fn restart_file(path: &Path, g: &str) -> PathBuf {
    path.join(format!("restart-{g}"))
}
fn request_restart(path: &Path) -> Result<(), String> {
    match status_at(path) {
        Status::Restarting => return Ok(()),
        Status::Ready(_) => {}
        _ => return Err("Open WebUI is not running".into()),
    }
    let signal = restart_file(path, &generation(path)?);
    match File::create_new(signal) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}
pub(crate) fn restart(agent: &str, network: &str) -> Result<(), String> {
    request_restart(&dir(agent, network)?)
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
    let path = dir(agent, network)?;
    fs::create_dir_all(&path).map_err(|e| e.to_string())?;
    if matches!(
        status_at(&path),
        Status::Starting | Status::PreparingRuntime | Status::Restarting | Status::Ready(_)
    ) {
        return Ok(());
    }
    let mut cmd = std::process::Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
    background(&mut cmd);
    cmd.args(["--webui-supervisor", agent, network])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    Ok(())
}
#[cfg(windows)]
fn extract(exe: &Path, root: &Path) -> Result<PathBuf, String> {
    use std::io::{Read, Seek, SeekFrom};
    fs::create_dir_all(root).map_err(|e| e.to_string())?;
    let guard = lockfile(&root.join("runtime.lock"))?;
    FileExt::lock(&guard).map_err(|e| e.to_string())?;
    let dest = root.join(VERSION);
    if dest.join("complete").is_file() {
        return Ok(dest);
    }
    let mut file = File::open(exe).map_err(|e| e.to_string())?;
    file.seek(SeekFrom::End(-16)).map_err(|e| e.to_string())?;
    let mut footer = [0; 16];
    file.read_exact(&mut footer).map_err(|e| e.to_string())?;
    if &footer[8..] != b"TSNGWEB1" {
        return Err("This tray build has no bundled WebUI runtime".into());
    }
    let mut archive =
        zip::ZipArchive::new(file).map_err(|e| format!("Invalid WebUI runtime: {e}"))?;
    fs::create_dir_all(&dest).map_err(|e| e.to_string())?;
    archive
        .extract(&dest)
        .map_err(|e| format!("Cannot unpack WebUI runtime: {e}"))?;
    fs::write(dest.join("complete"), VERSION).map_err(|e| e.to_string())?;
    Ok(dest)
}

fn acquire(path: &Path) -> Result<Option<File>, String> {
    let guard = lockfile(&path.join("owner.lock"))?;
    match FileExt::try_lock(&guard) {
        Ok(()) => {
            state(path, &Status::Starting)?;
            Ok(Some(guard))
        }
        Err(fs4::TryLockError::WouldBlock) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

pub(crate) async fn supervise(agent: &str, n: &str) -> Result<(), String> {
    let path = dir(agent, n)?;
    fs::create_dir_all(&path).map_err(|e| e.to_string())?;
    tsunagi::storage::restrict_dir_permissions(&path).map_err(|e| e.to_string())?;
    let Some(_guard) = acquire(&path)? else {
        return Ok(());
    };
    let result = run(&path, agent, n).await;
    state(
        &path,
        &match &result {
            Ok(()) => Status::Idle,
            Err(e) => Status::Failed(e.clone()),
        },
    )?;
    result
}
async fn run(path: &Path, agent: &str, n: &str) -> Result<(), String> {
    let socket = crate::agent::resolve_socket();
    let network = n.parse().map_err(|_| "Invalid network ID")?;
    let owner = tsunagi::ipc::network_owner(&socket, network)
        .await
        .map_err(|e| e.to_string())?
        .ok_or("Network is no longer enabled")?;
    if owner.0.to_string() != agent {
        return Err("Agent identity changed".into());
    }
    let snapshot = tsunagi::ipc::ai(&socket, n, r#"{"action":"list"}"#.into())
        .await
        .map_err(|e| e.to_string())?;
    let snapshot: tsunagi_ai::Snapshot =
        serde_json::from_str(&snapshot).map_err(|_| "Invalid network catalog")?;
    state(path, &Status::PreparingRuntime)?;
    let (python, packages) = python_runtime().await?;
    let server = Server {
        socket,
        network,
        owner,
        python,
        packages,
        gateway: snapshot.gateway,
    };
    let mut previous_port = 0;
    while let Some(port) = server.serve(path, previous_port).await? {
        previous_port = port;
    }
    Ok(())
}
struct Server {
    socket: PathBuf,
    network: tsunagi::NetworkId,
    owner: (tsunagi::iroh_types::EndpointId, u32),
    python: PathBuf,
    packages: PathBuf,
    gateway: String,
}
impl Server {
    async fn serve(&self, path: &Path, previous_port: u16) -> Result<Option<u16>, String> {
        state(path, &Status::Starting)?;
        let script = path.join("launch.py");
        fs::write(&script, include_str!("webui.py")).map_err(|e| e.to_string())?;
        let port_file = path.join("port");
        fs::write(&port_file, "").map_err(|e| e.to_string())?;
        let nonce = hex::encode(rand::random::<[u8; 32]>());
        let mut cmd = std::process::Command::new(&self.python);
        background(&mut cmd);
        let log = File::create(path.join("startup.log")).map_err(|e| e.to_string())?;
        let mut child = tokio::process::Command::from(cmd)
            .arg("-I")
            .arg(script)
            .arg(&self.packages)
            .arg(path)
            .arg(&self.gateway)
            .arg(previous_port.to_string())
            .current_dir(path)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::from(log))
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("Cannot start Open WebUI Python: {e}"))?;
        {
            use tokio::io::AsyncWriteExt;
            let mut input = child
                .stdin
                .take()
                .ok_or("Missing Open WebUI startup pipe")?;
            input
                .write_all(nonce.as_bytes())
                .await
                .map_err(|e| e.to_string())?;
        }
        let http = tsunagi_ai::http_client()?
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .map_err(|e| e.to_string())?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(150);
        let (port, generation) = loop {
            if let Some(code) = child.try_wait().map_err(|e| e.to_string())? {
                return Err(format!(
                    "Open WebUI exited ({code}). See {}",
                    path.join("startup.log").display()
                ));
            }
            if tokio::time::Instant::now() > deadline {
                return Err("Open WebUI readiness check timed out".into());
            }
            if let Some(port) = fs::read_to_string(&port_file)
                .ok()
                .and_then(|p| p.trim().parse::<u16>().ok())
            {
                let url = format!("http://127.0.0.1:{port}");
                if http
                    .get(format!("{url}/tsunagi/ready"))
                    .bearer_auth(&nonce)
                    .send()
                    .await
                    .is_ok_and(|r| r.status().is_success())
                {
                    let generation = publish_generation(path)?;
                    state(path, &Status::Ready(url))?;
                    break (port, generation);
                }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        };
        let mut poll = tokio::time::interval(Duration::from_secs(3));
        let mut last_seen = tokio::time::Instant::now();
        loop {
            tokio::select! {
                result=child.wait()=>return Err(format!("Open WebUI exited ({})",result.map_err(|e|e.to_string())?)),
                _=poll.tick()=>match tsunagi::ipc::network_owner(&self.socket,self.network).await {
                    Ok(Some(owner)) if owner==self.owner =>last_seen=tokio::time::Instant::now(),
                    Err(_) if last_seen.elapsed()<Duration::from_secs(12)=>{},
                    _=>break,
                },
                _=tokio::time::sleep(Duration::from_millis(350))=>{
                    if take_restart(path,&generation)? {
                        child.kill().await.map_err(|e|e.to_string())?;
                        return Ok(Some(port));
                    }
                },
            }
        }
        let _ = child.kill().await;
        Ok(None)
    }
}

#[cfg(windows)]
async fn python_runtime() -> Result<(PathBuf, PathBuf), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let parent = root()?.join("runtime");
    let runtime = tokio::task::spawn_blocking(move || extract(&exe, &parent))
        .await
        .map_err(|e| e.to_string())??;
    Ok((runtime.join("python/python.exe"), runtime.join("packages")))
}

#[cfg(not(windows))]
async fn python_runtime() -> Result<(PathBuf, PathBuf), String> {
    let python = std::env::var_os("TSUNAGI_WEBUI_PYTHON").ok_or(
        "Set TSUNAGI_WEBUI_PYTHON to the Python executable in an environment containing open-webui 0.14.0",
    )?;
    let python = PathBuf::from(python);
    if !python.is_absolute() || !python.is_file() {
        return Err(
            "TSUNAGI_WEBUI_PYTHON must be the absolute path to the Python executable".into(),
        );
    }
    Ok((python, PathBuf::new()))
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
