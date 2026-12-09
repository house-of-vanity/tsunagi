//! Locate the optional release component without starting or installing anything.
#[cfg(any(test, windows, target_os = "linux"))]
use std::path::Path;
use std::path::PathBuf;

pub(super) struct Runtime {
    pub(super) python: PathBuf,
    pub(super) packages: PathBuf,
}

#[cfg(any(test, windows, target_os = "linux"))]
impl Runtime {
    pub(super) fn installed(root: &Path) -> Option<Self> {
        let python = root.join(if cfg!(windows) {
            "python/python.exe"
        } else {
            "python/bin/python3.12"
        });
        let packages = root.join("packages");
        (python.is_file() && packages.join("open_webui/main.py").is_file())
            .then_some(Self { python, packages })
    }
}

pub(super) fn resolve() -> Result<Runtime, String> {
    #[cfg(target_os = "linux")]
    if let Some(path) = std::env::var_os("TSUNAGI_WEBUI_PYTHON") {
        let python = PathBuf::from(path);
        if python.is_absolute() && python.is_file() {
            return Ok(Runtime {
                python,
                packages: PathBuf::new(),
            });
        }
        return Err(
            "TSUNAGI_WEBUI_PYTHON must point to an existing absolute Python executable".into(),
        );
    }
    #[cfg(windows)]
    let (root, hint) = (
        std::env::current_exe()
            .map_err(|e| e.to_string())?
            .with_file_name("openwebui"),
        "Run Tsunagi Setup and select the Open WebUI component.",
    );
    #[cfg(target_os = "linux")]
    let (root, hint) = (
        PathBuf::from("/usr/lib/tsunagi/openwebui"),
        "On Arch, install tsunagi-client-openwebui. For a custom environment set TSUNAGI_WEBUI_PYTHON.",
    );
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Err("Open WebUI is available on Windows and Linux".into())
    }
    #[cfg(any(windows, target_os = "linux"))]
    Runtime::installed(&root)
        .ok_or_else(|| format!("Open WebUI runtime missing or incomplete. {hint}"))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::fs;

    #[test]
    fn only_a_complete_installed_component_is_available() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        assert!(Runtime::installed(root).is_none());
        let bin = root.join(if cfg!(windows) {
            "python/python.exe"
        } else {
            "python/bin/python3.12"
        });
        fs::create_dir_all(bin.parent().unwrap()).unwrap();
        fs::write(&bin, []).unwrap();
        assert!(Runtime::installed(root).is_none());
        fs::create_dir_all(root.join("packages/open_webui")).unwrap();
        fs::write(root.join("packages/open_webui/main.py"), []).unwrap();
        let runtime = Runtime::installed(root).unwrap();
        assert_eq!(runtime.python, bin);
        assert_eq!(runtime.packages, root.join("packages"));
    }
}
