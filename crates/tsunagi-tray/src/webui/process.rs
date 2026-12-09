//! Keep the server and its descendants within the lifetime of their owner.
use std::{
    io,
    process::{Command, Stdio},
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    process::{Child, ChildStdin},
};

pub(super) struct Worker {
    tree: Tree,
    input: ChildStdin,
    pub(super) child: Child,
}

impl Worker {
    /// Python cannot import Open WebUI or spawn helpers until containment is ready.
    pub(super) async fn spawn(mut command: Command, nonce: &str) -> io::Result<Self> {
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(&mut command, 0);
        super::background(&mut command);
        let mut child = tokio::process::Command::from(command)
            .stdin(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let tree = Tree::attach(&child)?;
        let mut input = child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("Missing Python lifetime pipe"))?;
        input.write_all(format!("{nonce}\n").as_bytes()).await?;
        Ok(Self { tree, input, child })
    }

    pub(super) async fn shutdown(mut self) -> io::Result<()> {
        if self.child.try_wait()?.is_none() {
            let _ = self.input.write_all(b"Q").await;
            let _ = tokio::time::timeout(Duration::from_secs(3), self.child.wait()).await;
        }
        self.tree.terminate();
        self.child.wait().await?;
        Ok(())
    }
}

#[cfg(windows)]
struct Tree(std::os::windows::io::OwnedHandle);

#[cfg(windows)]
impl Tree {
    // The child is waiting on its private startup pipe. Opening the gate only
    // after job assignment closes the spawn/assignment race on owner death.
    #[allow(unsafe_code)]
    pub(super) fn attach(child: &Child) -> io::Result<Self> {
        use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
        use windows_sys::Win32::System::JobObjects::*;
        let process = child
            .raw_handle()
            .ok_or_else(|| io::Error::other("Python already exited"))?;
        // SAFETY: null attributes create an unnamed, non-inheritable job. We
        // take ownership once and keep both handles live through assignment.
        unsafe {
            let raw = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if raw.is_null() {
                return Err(io::Error::last_os_error());
            }
            let job = OwnedHandle::from_raw_handle(raw);
            let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(
                job.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                size_of_val(&limits) as u32,
            ) == 0
                || AssignProcessToJobObject(job.as_raw_handle(), process) == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(job))
        }
    }

    pub(super) fn terminate(self) {
        drop(self.0);
    }
}

#[cfg(unix)]
struct Tree(nix::unistd::Pid);

#[cfg(unix)]
impl Tree {
    pub(super) fn attach(child: &Child) -> io::Result<Self> {
        let pid = child
            .id()
            .ok_or_else(|| io::Error::other("Python already exited"))?;
        Ok(Self(nix::unistd::Pid::from_raw(pid as i32)))
    }

    pub(super) fn terminate(self) {
        drop(self);
    }
}

#[cfg(unix)]
impl Drop for Tree {
    fn drop(&mut self) {
        let _ = nix::sys::signal::killpg(self.0, nix::sys::signal::Signal::SIGKILL);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use std::process::Stdio;
    use tokio::io::AsyncReadExt;
    #[cfg(windows)]
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::process::Command;

    fn fixture(role: &str, address: &str) -> Command {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", "webui::process::tests::owned_process_fixture"])
            .env("TSUNAGI_TEST_TREE_ROLE", role)
            .env("TSUNAGI_TEST_TREE_ADDRESS", address)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        cmd
    }

    #[tokio::test]
    async fn killing_the_owner_closes_both_worker_and_grandchild_connections() {
        let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut owner = fixture("owner", &listen.local_addr().unwrap().to_string())
            .spawn()
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            let (mut first, _) = listen.accept().await.unwrap();
            let (mut second, _) = listen.accept().await.unwrap();
            owner.kill().await.unwrap();
            for stream in [&mut first, &mut second] {
                let e = stream.read_u8().await.expect_err("owned connection closes");
                assert!(
                    matches!(
                        e.kind(),
                        io::ErrorKind::UnexpectedEof
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted
                    ),
                    "{e}"
                );
            }
        })
        .await
        .expect("whole process tree exits with its owner");
    }

    #[tokio::test]
    async fn owned_process_fixture() {
        let Ok(role) = std::env::var("TSUNAGI_TEST_TREE_ROLE") else {
            return;
        };
        let addr = std::env::var("TSUNAGI_TEST_TREE_ADDRESS").unwrap();
        if role == "owner" {
            #[cfg(unix)]
            {
                // Use the real Python pipe watcher with a stdlib-only worker and
                // descendant. Both connections must close even after SIGKILL.
                let mut cmd = std::process::Command::new("python3");
                cmd.args(["-I", "-c", concat!(include_str!("owner_pipe.py"), r#"
import socket
import subprocess
import sys
watch_owner(lambda: None)
host, port = sys.argv[1].split(":")
sock = socket.create_connection((host, int(port)))
descendant = 'import socket, sys; sock = socket.create_connection((sys.argv[1], int(sys.argv[2]))); sock.recv(1)'
subprocess.Popen([sys.executable, "-I", "-c", descendant, host, port])
sock.recv(1)
"#), &addr]);
                let mut worker = Worker::spawn(cmd, &"a".repeat(64)).await.unwrap();
                worker.child.wait().await.unwrap();
            }
            #[cfg(windows)]
            {
                let mut worker = fixture("worker", &addr)
                    .stdin(Stdio::piped())
                    .spawn()
                    .unwrap();
                let _job = Tree::attach(&worker).unwrap();
                worker.stdin.take().unwrap().write_all(b"S").await.unwrap();
                worker.wait().await.unwrap();
            }
        } else {
            let _descendant = if role == "worker" {
                use std::io::Read;
                let mut gate = [0; 1];
                std::io::stdin().read_exact(&mut gate).unwrap();
                Some(fixture("descendant", &addr).spawn().unwrap())
            } else {
                None
            };
            let mut socket = TcpStream::connect(&addr).await.unwrap();
            let _ = socket.read_u8().await;
        }
    }
}
