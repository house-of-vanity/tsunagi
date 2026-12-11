use std::time::Duration;
use tsunagi_ai::codex_cli::CliKind;
#[derive(Default)]
pub(super) struct PendingWorker(Option<tokio::process::Child>);
impl PendingWorker {
    pub fn keep(&mut self) {
        self.0.take();
    }
}
impl Drop for PendingWorker {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            let _ = child.start_kill();
        }
    }
}
pub(super) async fn launch(
    executable: std::path::PathBuf,
    kind: CliKind,
    registration: &mut PendingWorker,
) -> Result<(String, String), String> {
    let tray = std::env::current_exe().map_err(|e| format!("Cannot locate Tsunagi tray: {e}"))?;
    let mut command = std::process::Command::new(tray);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    command
        .arg("ai-worker")
        .arg(executable)
        .arg("--provider")
        .arg(match kind {
            CliKind::Codex => "codex",
            CliKind::Claude => "claude",
        });
    let mut child = tokio::process::Command::from(command)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .stdin(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("Cannot start Tsunagi CLI worker: {e}"))?;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt};
    let mut line = String::new();
    let out = child
        .stdout
        .take()
        .ok_or("Worker registration pipe unavailable")?;
    registration.0 = Some(child);
    tokio::time::timeout(
        Duration::from_secs(8),
        tokio::io::BufReader::new(out.take(1024)).read_line(&mut line),
    )
    .await
    .map_err(|_| "Worker registration timed out")?
    .map_err(|e| e.to_string())?;
    let info: serde_json::Value =
        serde_json::from_str(&line).map_err(|_| "Invalid worker registration")?;
    let address = info["address"]
        .as_str()
        .ok_or("Missing worker address")?
        .into();
    let key = info["key"].as_str().ok_or("Missing worker key")?.to_owned();
    Ok((address, key))
}

pub(super) async fn serve(socket: &std::path::Path) -> super::admin_cli::Result<()> {
    use tsunagi_ai::broker::{Job, Message, Outcome};
    let socket = socket.to_owned();
    if !tsunagi::ipc::is_serving(&socket).await {
        return Err("Agent is not running. Start tsng up first.".into());
    }
    let rpc = |msg: Message| {
        let socket = socket.clone();
        async move {
            let raw = serde_json::to_string(&msg).map_err(|_| "Invalid worker request")?;
            tsunagi::ipc::ai(&socket, "codex-worker", raw)
                .await
                .map_err(|e| e.to_string())
        }
    };
    loop {
        let request = rpc(Message::Poll)
            .await
            .ok()
            .and_then(|s| serde_json::from_str::<Option<(u64, Job)>>(&s).ok())
            .flatten();
        if let Some((ticket, job)) = request {
            let mut registration = PendingWorker(None);
            let result = async {
                let kind = match &job {
                    Job::Scan { cli } | Job::Start { cli, .. } => *cli,
                };
                let scan = tsunagi_ai::cli_discovery::scan(String::new(), false, kind).await?;
                match job {
                    Job::Scan { .. } => Ok(Outcome::Scanned(
                        scan.installs
                            .into_iter()
                            .map(|i| (i.path.display().to_string(), i.status))
                            .collect(),
                    )),
                    Job::Start { selection, .. } => {
                        let chosen = if selection.is_empty() {
                            scan.selected.and_then(|i| scan.installs.get(i))
                        } else {
                            scan.installs
                                .iter()
                                .find(|i| i.path.to_str() == Some(selection.as_str()))
                        }
                        .ok_or("CLI installation unavailable on this device")?;
                        let (address, key) =
                            launch(chosen.path.clone(), kind, &mut registration).await?;
                        Ok(Outcome::Started { address, key })
                    }
                }
            }
            .await;
            if rpc(Message::Complete { ticket, result }).await.is_ok() {
                registration.0.take();
            }
        }
        tokio::select! { _=tokio::signal::ctrl_c()=>return Ok(()), _=tokio::time::sleep(Duration::from_secs(1))=>{} }
    }
}
