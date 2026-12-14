//! Device-local opt-in routes. These grants are never synchronized with a profile.
use crate::{Service, gateway};
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Weak},
};
use tsunagi::iroh_types::EndpointId;

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Grant {
    pub profile: EndpointId,
    pub peer: EndpointId,
    pub endpoint: [u8; 16],
    pub alias: String,
    pub enabled: bool,
}
#[derive(Clone, Default, Serialize, Deserialize)]
struct Config {
    port: u16,
    grants: Vec<Grant>,
}
struct State {
    config: Config,
    task: Option<tokio::task::JoinHandle<()>>,
    address: SocketAddr,
    error: Option<String>,
}
impl Drop for State {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}
pub(crate) struct LocalApi {
    path: PathBuf,
    bind: SocketAddr,
    port: std::sync::atomic::AtomicU16,
    service: std::sync::OnceLock<Weak<Service>>,
    state: tokio::sync::Mutex<State>,
}
impl LocalApi {
    pub async fn open(path: PathBuf, bind: SocketAddr) -> Result<Self, String> {
        let file = path.clone();
        let config: Config = tokio::task::spawn_blocking(move || {
            let db = rusqlite::Connection::open(file).map_err(|e| e.to_string())?;
            db.execute_batch("CREATE TABLE IF NOT EXISTS local_api(id INTEGER PRIMARY KEY CHECK(id=1), config TEXT NOT NULL)").map_err(|e| e.to_string())?;
            let raw: Option<String> = db.query_row("SELECT config FROM local_api WHERE id=1", [], |r| r.get(0)).optional().map_err(|e| e.to_string())?;
            raw.map(|v| serde_json::from_str(&v).map_err(|_| "Invalid saved local API configuration".to_owned())).transpose().map(Option::unwrap_or_default)
        }).await.map_err(|e| e.to_string())??;
        Ok(Self {
            path,
            bind,
            port: std::sync::atomic::AtomicU16::new(if bind.port() == 0 {
                config.port
            } else {
                bind.port()
            }),
            service: Default::default(),
            state: tokio::sync::Mutex::new(State {
                config,
                task: None,
                address: bind,
                error: None,
            }),
        })
    }
    pub fn start(service: &Arc<Service>) {
        let weak = Arc::downgrade(service);
        let _ = service.local_api.service.set(weak.clone());
        tokio::spawn(async move {
            loop {
                let Some(service) = weak.upgrade() else { break };
                if let Ok(profile) = service.active_profile().await {
                    // A profile switch must close its predecessor's listener, even without a GUI.
                    let _ = service.local_api.reconcile(profile).await;
                }
                drop(service);
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        });
    }
    async fn persist(&self, config: &Config) -> Result<(), String> {
        let data = serde_json::to_string(config).map_err(|e| e.to_string())?;
        let file = self.path.clone();
        tokio::task::spawn_blocking(move || {
            let db = rusqlite::Connection::open(file).map_err(|e| e.to_string())?;
            db.execute("INSERT INTO local_api VALUES(1,?1) ON CONFLICT(id) DO UPDATE SET config=excluded.config", [data]).map_err(|e| e.to_string())?;
            Ok(())
        }).await.map_err(|e| e.to_string())?
    }
    async fn listen(&self, state: &mut State, profile: EndpointId) -> Result<(), String> {
        let enabled = self
            .service
            .get()
            .and_then(std::sync::Weak::upgrade)
            .is_some_and(|s| s.agent.plugins().airs)
            && state
                .config
                .grants
                .iter()
                .any(|g| g.profile == profile && g.enabled);
        if !enabled {
            if let Some(task) = state.task.take() {
                task.abort();
                let _ = task.await;
            }
            state.error = None;
            return Ok(());
        }
        if state.task.as_ref().is_some_and(|t| !t.is_finished()) {
            return Ok(());
        }
        let mut bind = self.bind;
        if bind.port() == 0 {
            bind.set_port(state.config.port);
        }
        let listener = tokio::net::TcpListener::bind(bind).await.map_err(|e| {
            format!("Cannot start local API on {bind}: {e}. Choose another --ai-bind address.")
        })?;
        state.address = listener.local_addr().map_err(|e| e.to_string())?;
        state.config.port = state.address.port();
        self.port
            .store(state.address.port(), std::sync::atomic::Ordering::Relaxed);
        self.persist(&state.config).await?;
        let weak = self
            .service
            .get()
            .cloned()
            .ok_or("API service is not ready")?;
        state.task = Some(tokio::spawn(async move {
            // Aborting this task also drops the listener; handlers still enforce live grants.
            let _ = axum::serve(listener, gateway::router(weak)).await;
        }));
        state.error = None;
        Ok(())
    }
    pub async fn reconcile(&self, profile: EndpointId) -> Result<(), String> {
        let mut state = self.state.lock().await;
        let result = self.listen(&mut state, profile).await;
        if let Err(e) = &result {
            state.error = Some(e.clone());
        }
        result
    }
    pub async fn set(
        &self,
        profile: EndpointId,
        peer: EndpointId,
        endpoint: [u8; 16],
        name: &str,
        enabled: bool,
    ) -> Result<(), String> {
        let mut state = self.state.lock().await;
        let before = state.config.clone();
        if let Some(grant) = state
            .config
            .grants
            .iter_mut()
            .find(|g| g.profile == profile && g.peer == peer && g.endpoint == endpoint)
        {
            grant.enabled = enabled;
        } else if enabled {
            if state.config.grants.len() >= 4096 {
                return Err("Local API route limit reached".into());
            }
            let slug = name
                .to_ascii_lowercase()
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                .collect::<String>()
                .split('-')
                .filter(|v| !v.is_empty())
                .collect::<Vec<_>>()
                .join("-");
            let slug = if slug.is_empty() {
                "provider"
            } else {
                &slug[..slug.len().min(20)]
            }
            .trim_end_matches('-');
            let hash = hex::encode(Sha256::digest(format!(
                "{profile}/{peer}/{}",
                hex::encode(endpoint)
            )));
            let alias = format!("{slug}-{}", &hash[..12]);
            if state.config.grants.iter().any(|g| g.alias == alias) {
                return Err("Local API alias collision".into());
            }
            state.config.grants.push(Grant {
                profile,
                peer,
                endpoint,
                alias,
                enabled,
            });
        }
        if let Err(e) = self.persist(&state.config).await {
            state.config = before;
            return Err(e);
        }
        if let Err(e) = self.listen(&mut state, profile).await {
            state.config = before;
            self.persist(&state.config).await?;
            state.error = Some(e.clone());
            return Err(e);
        }
        Ok(())
    }
    pub async fn info(&self, profile: EndpointId) -> (SocketAddr, Vec<Grant>, Option<String>) {
        let state = self.state.lock().await;
        let mut address = self.address();
        if address.ip().is_unspecified() {
            address.set_ip(if address.is_ipv4() {
                std::net::Ipv4Addr::LOCALHOST.into()
            } else {
                std::net::Ipv6Addr::LOCALHOST.into()
            });
        }
        (
            address,
            state
                .config
                .grants
                .iter()
                .filter(|g| g.profile == profile && g.enabled)
                .cloned()
                .collect(),
            state.error.clone(),
        )
    }
    pub fn address(&self) -> SocketAddr {
        let mut address = self.bind;
        address.set_port(self.port.load(std::sync::atomic::Ordering::Relaxed));
        if address.ip().is_unspecified() {
            address.set_ip(if address.is_ipv4() {
                std::net::Ipv4Addr::LOCALHOST.into()
            } else {
                std::net::Ipv6Addr::LOCALHOST.into()
            });
        }
        address
    }
    pub fn loopback_only(&self) -> bool {
        self.bind.ip().is_loopback()
    }
}
