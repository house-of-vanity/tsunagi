//! A device keeps its browser port while the profile-specific worker changes.
//! Each accepted connection belongs to one worker for its entire lifetime.
use std::{fs, io, net::Ipv4Addr, path::Path, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
    task::JoinHandle,
};

pub(super) struct Browser {
    pub(super) port: u16,
    backend: watch::Sender<Option<u16>>,
    listener: JoinHandle<()>,
}

impl Browser {
    pub(super) async fn listen(directory: &Path) -> Result<Self, String> {
        let file = directory.join("browser-port");
        let preferred = match fs::read_to_string(&file) {
            Ok(value) => value
                .trim()
                .parse::<u16>()
                .map_err(|_| "Invalid saved WebUI port")?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => 0,
            Err(error) => return Err(error.to_string()),
        };
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, preferred))
            .await
            .map_err(|e| format!("Cannot open the local WebUI port {preferred}: {e}. Free the port or remove {} to choose a new one.", file.display()))?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        if preferred == 0 {
            fs::write(file, port.to_string()).map_err(|e| e.to_string())?;
        }
        let (backend, route) = watch::channel(None);
        let listener = tokio::spawn(async move {
            let slots = Arc::new(Semaphore::new(256));
            while let Ok((socket, _)) = listener.accept().await {
                let Ok(slot) = slots.clone().try_acquire_owned() else {
                    continue;
                };
                let mut route = route.clone();
                let port = *route.borrow_and_update();
                tokio::spawn(async move {
                    let _slot = slot;
                    tokio::select! {
                        biased;
                        _ = route.changed() => {},
                        _ = forward(socket, port) => {},
                    }
                });
            }
        });
        Ok(Self {
            port,
            backend,
            listener,
        })
    }

    pub(super) fn route(&self, port: Option<u16>) {
        self.backend.send_replace(port);
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        self.listener.abort();
    }
}

async fn forward(mut socket: TcpStream, port: Option<u16>) -> io::Result<()> {
    if let Some(port) = port {
        let mut worker = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?;
        tokio::io::copy_bidirectional(&mut socket, &mut worker).await?;
    } else {
        // Never buffer or replay a request across a profile change. A navigation
        // can retry while Python loads. A write receives an ordinary 503.
        let mut buf = [0; 4096];
        let n = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut buf)).await??;
        socket.write_all(b"HTTP/1.1 503 Service Unavailable\r\nCache-Control: no-store\r\nRetry-After: 1\r\nContent-Type: text/html; charset=utf-8\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n").await?;
        if buf[..n].starts_with(b"GET ") {
            socket.write_all(b"<!doctype html><meta http-equiv=refresh content=1><title>Open WebUI</title><p>Opening the active profile&hellip;</p>").await?;
        }
        socket.shutdown().await?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "browser_tests.rs"]
mod tests;
