//! Local lifecycle for the bundled Immich server.
//!
//! A single supervisor belongs to the persistent tray. It never accepts a
//! command, path, port or URL supplied by a network peer.
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

#[cfg(windows)]
mod job;
#[cfg(test)]
mod tests;

/// Local bundle, validated once before running a fixed entry point.
pub struct Bundle {
    root: PathBuf,
    /// Upstream tag or commit displayed by the tray.
    pub reference: String,
}

#[derive(Deserialize)]
struct Manifest {
    #[serde(rename = "ref")]
    reference: String,
    commit: String,
    entry: String,
}

impl Bundle {
    /// Read only the metadata beside the installed node.exe.
    pub fn load(root: PathBuf) -> io::Result<Self> {
        let mut bytes = Vec::new();
        File::open(root.join("manifest.json"))?
            .take(8193)
            .read_to_end(&mut bytes)?;
        let manifest: Manifest = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        if bytes.len() > 8192
            || manifest.entry != "launch.cjs"
            || manifest.reference.is_empty()
            || manifest.reference.len() > 128
            || manifest.reference.chars().any(char::is_control)
            || manifest.commit.len() != 40
            || !manifest.commit.bytes().all(|b| b.is_ascii_hexdigit())
            || !root.is_absolute()
            || !root.join("node.exe").is_file()
            || !root.join("launch.cjs").is_file()
        {
            return Err(io::Error::other("Incomplete or invalid Renshi bundle"));
        }
        Ok(Self {
            root,
            reference: manifest.reference,
        })
    }
}

/// No paths, URLs, credentials or raw process output may cross the UI boundary.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum State {
    /// Waiting for an active Tsunagi session.
    Waiting,
    /// Explicitly paused for this profile.
    Stopped,
    /// VPN is disabled on this device.
    RequiresVpn,
    /// Failed to create the initial VPN.
    NetworkError,
    /// No database was assigned to the current profile.
    DatabaseRequired,
    /// The processes are starting or recovering.
    Starting,
    /// The server is offering admin registration, which Renshi must not open.
    NeedsSetup,
    /// Both health and configuration checks succeeded.
    Ready,
    /// Bundle launch failed or its child exited.
    Failed,
}

// A convenience URL must never silently become another profile's library.
fn pin_database(root: &Path, profile: [u8; 32]) -> io::Result<()> {
    let path = root.join("default-profile");
    match File::create_new(&path) {
        Ok(mut file) => file.write_all(&profile),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let mut stored = Vec::new();
            File::open(path)?.take(33).read_to_end(&mut stored)?;
            if stored == profile {
                Ok(())
            } else {
                Err(io::Error::other("Database belongs to another profile"))
            }
        }
        Err(e) => Err(e),
    }
}

fn database(root: &Path, profile: [u8; 32]) -> Option<String> {
    let value = std::env::var(format!("RENSHI_DB_URL_{}", hex::encode(profile)))
        .ok()
        .or_else(|| {
            let value = std::env::var("RENSHI_DB_URL").ok()?;
            pin_database(root, profile).ok()?;
            Some(value)
        })?;
    (value.starts_with("postgres://") || value.starts_with("postgresql://")).then_some(value)
}

struct Process {
    child: Child,
    port: u16,
    started: Instant,
    #[cfg(windows)]
    job: Option<std::os::windows::io::OwnedHandle>,
}

impl Process {
    fn launch(bundle: &Bundle, data: &Path, profile: [u8; 32], database: &str) -> io::Result<Self> {
        let profile = hex::encode(profile);
        let dir = data.join(&profile);
        fs::create_dir_all(&dir)?;
        let port = TcpListener::bind(("127.0.0.1", 0))?.local_addr()?.port();
        let mut command = Command::new(bundle.root.join("node.exe"));
        command
            .arg("launch.cjs")
            .current_dir(&bundle.root)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .env_clear()
            .env("RENSHI_PROFILE", profile)
            .env("RENSHI_DATA_DIR", dir)
            .env("RENSHI_WAIT_FOR_START", "1")
            .env("IMMICH_HOST", "127.0.0.1")
            .env("IMMICH_PORT", port.to_string())
            .env("DB_URL", database);
        // Do not leak credentials for other profiles or inherited NODE_OPTIONS.
        for key in [
            "SystemRoot",
            "WINDIR",
            "USERPROFILE",
            "LOCALAPPDATA",
            "APPDATA",
            "TEMP",
            "TMP",
            "ProgramData",
            "PATH",
            "PATHEXT",
            "ComSpec",
            "NUMBER_OF_PROCESSORS",
            "PROCESSOR_ARCHITECTURE",
            "HOME",
        ] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        #[cfg(windows)]
        std::os::windows::process::CommandExt::creation_flags(&mut command, 0x0800_0000);
        let mut process = Self {
            child: command.spawn()?,
            port,
            started: Instant::now(),
            #[cfg(windows)]
            job: None,
        };
        #[cfg(windows)]
        {
            process.job = Some(job::contain(&process.child)?);
        }
        process
            .child
            .stdin
            .as_mut()
            .ok_or_else(|| io::Error::other("Missing launcher pipe"))?
            .write_all(b"start\n")?;
        Ok(process)
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        // EOF asks the bootstrap to flush and stop all services. The job
        // closes even on a crash or if one of its descendants ignores EOF.
        drop(self.child.stdin.take());
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let _ = self.child.kill();
        let _ = self.child.try_wait();
    }
}

#[derive(PartialEq, Eq, Debug)]
enum Readiness {
    Pending,
    NeedsSetup,
    Ready,
}

async fn get(port: u16, endpoint: &str) -> Option<serde_json::Value> {
    use http_body_util::{BodyExt, Empty, Limited};
    use hyper::body::Bytes;
    use hyper_util::rt::TokioIo;
    // Dial the loopback socket directly. No system proxy, redirects, DNS
    // resolution or global TLS provider are involved in this check.
    tokio::time::timeout(Duration::from_millis(900), async {
        let socket = tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
            .await
            .ok()?;
        let (mut client, connection) = hyper::client::conn::http1::handshake(TokioIo::new(socket))
            .await
            .ok()?;
        let request = hyper::Request::get(format!("/api/server/{endpoint}"))
            .header("Host", format!("127.0.0.1:{port}"))
            .header("Connection", "close")
            .body(Empty::<Bytes>::new())
            .ok()?;
        let response = async {
            let reply = client.send_request(request).await.ok()?;
            if reply.status() != 200 {
                return None;
            }
            let body = Limited::new(reply.into_body(), 65536)
                .collect()
                .await
                .ok()?
                .to_bytes();
            serde_json::from_slice(&body).ok()
        };
        tokio::pin!(response);
        tokio::select! {
            result = &mut response => result,
            _ = connection => response.await,
        }
    })
    .await
    .ok()?
}

async fn probe(port: u16) -> Readiness {
    // The maintenance worker also answers pong. Require the DB-backed
    // configuration and keep Immich's administrator registration out of the UI.
    if !get(port, "ping").await.is_some_and(|p| p["res"] == "pong") {
        return Readiness::Pending;
    }
    match get(port, "config").await {
        Some(c) if c["maintenanceMode"] == false && c["isInitialized"] == true => Readiness::Ready,
        Some(c) if c["isInitialized"] == false => Readiness::NeedsSetup,
        _ => Readiness::Pending,
    }
}

/// All blocking process operations run on the tray's dedicated supervisor thread.
pub struct Supervisor {
    bundle: Bundle,
    data: PathBuf,
    running: Option<([u8; 32], Process)>,
    failed: Option<[u8; 32]>,
    // Drop the lock only after any running child has been stopped.
    _lock: File,
}

impl Supervisor {
    /// Hold a per-user exclusive lock across all profile changes.
    pub fn new(bundle: Bundle, data: PathBuf) -> io::Result<Self> {
        fs::create_dir_all(&data)?;
        let lock = File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(data.join("owner.lock"))?;
        lock.try_lock()?;
        Ok(Self {
            bundle,
            data,
            _lock: lock,
            running: None,
            failed: None,
        })
    }

    /// Stop the whole bundle before any change of profile or loss of the agent.
    pub fn stop(&mut self) {
        self.running = None;
        self.failed = None;
    }

    /// Reconcile the desired owner and verify readiness on each request to open.
    /// A URL is returned exclusively for a running, healthy instance.
    pub async fn poll(&mut self, profile: [u8; 32]) -> (State, Option<String>) {
        if self
            .running
            .as_ref()
            .is_some_and(|(owner, _)| *owner != profile)
        {
            self.stop();
        }
        if self.failed == Some(profile) {
            return (State::Failed, None);
        }
        if self.running.is_none() {
            let Some(url) = database(&self.data, profile) else {
                return (State::DatabaseRequired, None);
            };
            match Process::launch(&self.bundle, &self.data, profile, &url) {
                Ok(process) => self.running = Some((profile, process)),
                Err(_) => self.failed = Some(profile),
            }
        }
        if let Some((_, process)) = self.running.as_mut() {
            let health = probe(process.port).await;
            if let Ok(None) = process.child.try_wait() {
                match health {
                    Readiness::Ready => {
                        return (
                            State::Ready,
                            Some(format!("http://127.0.0.1:{}/", process.port)),
                        );
                    }
                    Readiness::NeedsSetup => return (State::NeedsSetup, None),
                    Readiness::Pending if process.started.elapsed() < Duration::from_secs(180) => {
                        return (State::Starting, None);
                    }
                    Readiness::Pending => {}
                }
            }
        }
        self.running = None;
        self.failed = Some(profile);
        (State::Failed, None)
    }
}
