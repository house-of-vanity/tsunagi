//! Resolve the interpreter and import directory shipped by each desktop platform.
use std::path::PathBuf;
#[cfg(windows)]
use {
    super::{lockfile, root},
    fs4::FileExt,
    std::{
        fs::{self, File},
        path::Path,
    },
};

pub(super) struct Runtime {
    pub(super) python: PathBuf,
    pub(super) packages: PathBuf,
}

#[cfg(windows)]
const VERSION: &str = "open-webui-0.14.0-py3.12.16-1";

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

#[cfg(windows)]
pub(super) async fn resolve() -> Result<Runtime, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let parent = root()?.join("runtime");
    let runtime = tokio::task::spawn_blocking(move || extract(&exe, &parent))
        .await
        .map_err(|e| e.to_string())??;
    Ok(Runtime {
        python: runtime.join("python/python.exe"),
        packages: runtime.join("packages"),
    })
}

#[cfg(not(windows))]
pub(super) async fn resolve() -> Result<Runtime, String> {
    let python = std::env::var_os("TSUNAGI_WEBUI_PYTHON").ok_or(
        "Set TSUNAGI_WEBUI_PYTHON to the Python executable in an environment containing open-webui 0.14.0",
    )?;
    let python = PathBuf::from(python);
    if !python.is_absolute() || !python.is_file() {
        return Err(
            "TSUNAGI_WEBUI_PYTHON must be the absolute path to the Python executable".into(),
        );
    }
    Ok(Runtime {
        python,
        packages: PathBuf::new(),
    })
}
