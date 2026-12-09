//! Owner-side process setup shared by Codex diagnostics and inference.
use serde::{Deserialize, Serialize};
use std::{path::Path, process::Stdio, time::Duration};
use tokio::{io::AsyncReadExt, process::Command, time::timeout};

/// Native CLI family, retained in the owner profile. Public catalogs use the Local badge.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum CliKind {
    /// OpenAI Codex app-server.
    #[default]
    Codex,
    /// Anthropic Claude Code in print mode.
    Claude,
}

impl CliKind {
    /// Executable name used for automatic discovery.
    pub fn binary(self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::Claude => "claude",
        }
    }
}

/// Local diagnostic data. Never include these observations in a peer announcement.
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Debug)]
pub enum CliStatus {
    /// The CLI did not identify itself successfully.
    Unavailable,
    /// The CLI reported that login credentials are present.
    SignedIn,
    /// The CLI exited unsuccessfully when asked to confirm login.
    LoginRequired,
    /// The CLI runs but its login status could not be determined.
    LoginUnknown,
}

pub(crate) fn command(path: &Path) -> Command {
    let mut cmd = Command::new(path);
    // npm launchers commonly use /usr/bin/env node. Finder does not inherit
    // the terminal PATH, so keep the selected installation's bin directory.
    if path.is_absolute()
        && let Some(bin) = path.parent()
    {
        let inherited = std::env::var_os("PATH").unwrap_or_default();
        let dirs = std::iter::once(bin.to_owned())
            .chain(std::env::split_paths(&inherited).filter(|p| p.is_absolute()));
        // A custom npm prefix can contain the launcher while Homebrew owns node.
        #[cfg(target_os = "macos")]
        let dirs = dirs.chain(
            ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"]
                .map(std::path::PathBuf::from),
        );
        if let Ok(value) = std::env::join_paths(dirs) {
            cmd.env("PATH", value);
        }
    }
    #[cfg(windows)]
    cmd.creation_flags(0x08000000);
    cmd.kill_on_drop(true);
    cmd
}

pub(crate) async fn login(path: &Path, kind: CliKind) -> CliStatus {
    let mut cmd = command(path);
    cmd.args(match kind {
        CliKind::Codex => ["login", "status"],
        CliKind::Claude => ["auth", "status"],
    })
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    match timeout(Duration::from_secs(8), cmd.status()).await {
        Ok(Ok(s)) if s.success() => CliStatus::SignedIn,
        Ok(Ok(s)) if s.code() == Some(1) => CliStatus::LoginRequired,
        _ => CliStatus::LoginUnknown,
    }
}

/// Verify that the selected program is Codex before asking it for login status.
pub async fn inspect(path: &Path) -> CliStatus {
    inspect_kind(path, CliKind::Codex).await
}

/// Verify the installed CLI family and the serving OS user's login.
pub async fn inspect_kind(path: &Path, kind: CliKind) -> CliStatus {
    let version = async {
        let mut child = command(path)
            .arg("--version")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .ok()?;
        let mut output = String::new();
        child
            .stdout
            .take()?
            .take(512)
            .read_to_string(&mut output)
            .await
            .ok()?;
        if output.len() == 512 || !child.wait().await.ok()?.success() {
            return None;
        }
        (match kind {
            CliKind::Codex => matches!(
                output.split_whitespace().next(),
                Some("codex-cli" | "codex")
            ),
            CliKind::Claude => output.trim_end().ends_with("(Claude Code)"),
        })
        .then_some(())
    };
    if !matches!(timeout(Duration::from_secs(4), version).await, Ok(Some(()))) {
        return CliStatus::Unavailable;
    }
    login(path, kind).await
}
