//! Discover owner-installed CLIs without relying on a terminal's startup files.
use crate::codex_cli::{CliKind, CliStatus, inspect_kind};
use futures_util::{StreamExt, stream};
use std::{
    collections::HashSet,
    env,
    path::{Path, PathBuf},
};

#[cfg(any(target_os = "macos", test))]
fn mac_locations(root: &Path, home: &Path, dirs: &mut Vec<PathBuf>) {
    dirs.extend([root.join("opt/homebrew/bin"), root.join("usr/local/bin")]);
    for apps in [root.join("Applications"), home.join("Applications")] {
        for bundle in ["ChatGPT.app", "Codex.app"] {
            let resources = apps.join(bundle).join("Contents/Resources");
            dirs.extend([
                resources.join("codex-cli/bin"),
                resources.join("codex-cli/CodexCLI.app/Contents/MacOS"),
                resources,
            ]);
        }
    }
}

fn node_locations(nvm: &Path, dirs: &mut Vec<PathBuf>) {
    if let Ok(versions) = nvm.join("versions/node").read_dir() {
        let mut bins: Vec<_> = versions.flatten().map(|v| v.path().join("bin")).collect();
        bins.sort();
        dirs.extend(bins.into_iter().rev());
    }
}

fn executable(path: &Path) -> bool {
    let Ok(meta) = path.metadata() else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return false;
        }
    }
    meta.is_file()
}

fn in_dirs(dirs: &[PathBuf], names: &[&str]) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    dirs.iter()
        .filter(|dir| dir.is_absolute())
        .flat_map(|dir| names.iter().map(|name| dir.join(name)))
        .filter(|p| executable(p) && seen.insert(p.canonicalize().unwrap_or_else(|_| p.clone())))
        .take(32)
        .collect()
}

fn candidates(input: &str) -> Vec<PathBuf> {
    let input = input.trim();
    let input = input
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(input);
    let home = directories::BaseDirs::new().map(|b| b.home_dir().to_owned());
    let path = Path::new(input);
    if path.components().count() > 1 || path.is_absolute() {
        let path = if let (Ok(rest), Some(home)) = (path.strip_prefix("~"), &home) {
            home.join(rest)
        } else {
            path.to_owned()
        };
        return std::path::absolute(path)
            .ok()
            .filter(|p| executable(p))
            .into_iter()
            .collect();
    }
    let mut dirs: Vec<_> = env::split_paths(&env::var_os("PATH").unwrap_or_default()).collect();
    for (var, subdir) in [
        ("NPM_CONFIG_PREFIX", if cfg!(windows) { "" } else { "bin" }),
        ("VOLTA_HOME", "bin"),
        ("PNPM_HOME", ""),
    ] {
        if let Some(value) = env::var_os(var) {
            dirs.push(PathBuf::from(value).join(subdir));
        }
    }
    if let Some(home) = home {
        #[cfg(target_os = "macos")]
        mac_locations(Path::new("/"), &home, &mut dirs);
        dirs.extend(
            [
                ".local/bin",
                ".codex/bin",
                ".cargo/bin",
                ".volta/bin",
                ".npm-global/bin",
                ".asdf/shims",
                ".local/share/mise/shims",
            ]
            .map(|p| home.join(p)),
        );
        node_locations(
            &env::var_os("NVM_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".nvm")),
            &mut dirs,
        );
    }
    #[cfg(windows)]
    if let Some(app_data) = env::var_os("APPDATA") {
        dirs.push(PathBuf::from(app_data).join("npm"));
    }
    #[cfg(windows)]
    if let Some(local) = env::var_os("LOCALAPPDATA") {
        let local = PathBuf::from(local);
        dirs.push(local.join("Microsoft/WindowsApps"));
        dirs.push(local.join("Microsoft/WinGet/Links"));
        if let Ok(entries) = local.join("Microsoft/WinGet/Packages").read_dir() {
            dirs.extend(
                entries
                    .flatten()
                    .filter(|e| {
                        e.file_name()
                            .to_string_lossy()
                            .starts_with("Anthropic.ClaudeCode_")
                    })
                    .map(|e| e.path()),
            );
        }
    }
    let name = if input.is_empty() { "codex" } else { input };
    #[cfg(windows)]
    if Path::new(name).extension().is_none() {
        return in_dirs(&dirs, &[&format!("{name}.exe"), &format!("{name}.cmd")]);
    }
    in_dirs(&dirs, &[name])
}

/// An owner-installed CLI and its current login status.
pub struct Install {
    /// Absolute executable path.
    pub path: PathBuf,
    /// Installation and sign-in observations.
    pub status: CliStatus,
}

/// Bounded discovery results for the current OS user.
pub struct Scan {
    /// Discovered installations.
    pub installs: Vec<Install>,
    /// Recommended installation index, when available.
    pub selected: Option<usize>,
}

/// Discover installed CLIs without shell startup files.
pub async fn scan(
    input: String,
    include_alternatives: bool,
    kind: CliKind,
) -> Result<Scan, String> {
    let automatic = input.trim().is_empty();
    let (paths, matching) = tokio::task::spawn_blocking(move || {
        let mut paths = candidates(if automatic { kind.binary() } else { &input });
        let matching = paths.len();
        if include_alternatives && !automatic {
            let mut seen: HashSet<PathBuf> = paths
                .iter()
                .map(|p| p.canonicalize().unwrap_or_else(|_| p.clone()))
                .collect();
            paths.extend(
                candidates(kind.binary())
                    .into_iter()
                    .filter(|p| seen.insert(p.canonicalize().unwrap_or_else(|_| p.clone()))),
            );
        }
        (paths, matching)
    })
    .await
    .map_err(|_| "CLI search interrupted")?;
    let installs: Vec<_> = stream::iter(paths)
        .map(|path| async move {
            let status = inspect_kind(&path, kind).await;
            Install { path, status }
        })
        .buffered(4)
        .collect()
        .await;
    let matches = &installs[..matching];
    let selected = preferred(matches);
    Ok(Scan { installs, selected })
}

fn preferred(matches: &[Install]) -> Option<usize> {
    matches
        .iter()
        .position(|i| i.status == CliStatus::SignedIn)
        .or_else(|| {
            matches
                .iter()
                .position(|i| i.status != CliStatus::Unavailable)
        })
        .or_else(|| (!matches.is_empty()).then_some(0))
}

/// Resolve a locally supplied executable selection.
pub async fn resolve(input: &str, kind: CliKind) -> Result<PathBuf, String> {
    let scan = scan(input.into(), false, kind).await?;
    scan.selected
        .and_then(|i| scan.installs.into_iter().nth(i))
        .filter(|i| i.status != CliStatus::Unavailable)
        .map(|i| i.path)
        .ok_or_else(|| {
            "Cannot run the selected CLI. Choose the installed executable and search again.".into()
        })
}

#[cfg(test)]
mod tests;
