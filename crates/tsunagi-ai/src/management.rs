use crate::{Registry, gateway, provider, registry::parse_id};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap},
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tsunagi::{
    Agent, NetworkId,
    ai::{AiCall, AiReply, EndpointBadge},
    iroh_types::EndpointId,
};

/// Local management requests. Content is never logged.
#[derive(Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum Command {
    List,
    CodexStatus {
        id: String,
    },
    Save {
        id: Option<String>,
        name: String,
        codex: bool,
        address: String,
        key: Option<String>,
    },
    Publish {
        id: String,
        enabled: bool,
    },
    Delete {
        id: String,
    },
    Models {
        peer: String,
        endpoint: String,
    },
    Test {
        peer: String,
        endpoint: String,
        model: String,
    },
}
/// Last observation by this consuming agent, scoped to one model route.
#[derive(Clone, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct Measurement {
    pub status: String,
    pub tested_at: Option<u64>,
    pub latency_ms: Option<u64>,
    pub first_text_ms: Option<u64>,
    pub output_tokens: Option<u64>,
    pub tokens_per_second: Option<f64>,
    pub generation_speed: Option<f64>,
    pub error: Option<String>,
}
impl Default for Measurement {
    fn default() -> Self {
        Self {
            status: "Untested".into(),
            tested_at: None,
            latency_ms: None,
            first_text_ms: None,
            output_tokens: None,
            tokens_per_second: None,
            generation_speed: None,
            error: None,
        }
    }
}
/// One model under an endpoint.
#[derive(Clone, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct Model {
    pub id: String,
    pub kind: String,
    pub test: Measurement,
}
/// Public route plus owner-only editable address on a local management connection.
#[derive(Clone, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct EndpointRow {
    pub peer: String,
    pub peer_name: String,
    pub id: String,
    pub name: String,
    pub badge: EndpointBadge,
    pub online: bool,
    pub published: bool,
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codex_status: Option<crate::codex_cli::CliStatus>,
    pub url: String,
    pub models: Vec<Model>,
}
/// Snapshot for a single network. Credentials are excluded.
#[derive(Clone, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct Snapshot {
    pub mine: Vec<EndpointRow>,
    pub rows: Vec<EndpointRow>,
    pub gateway: String,
}

type Route = (NetworkId, EndpointId, [u8; 16]);
/// Owns the agent's HTTP gateway, its provider registry and per-network observations.
pub struct Service {
    pub(crate) agent: Agent,
    pub(crate) registry: Arc<Registry>,
    address: SocketAddr,
    history: Mutex<BTreeMap<Route, EndpointRow>>,
    shutdown: tokio::sync::watch::Sender<()>,
}
impl Service {
    pub(crate) fn loopback_only(&self) -> bool {
        self.address.ip().is_loopback()
    }
    /// Bind the native API and install the provider host without starting a GUI.
    pub async fn open(agent: Agent, path: PathBuf, bind: SocketAddr) -> Result<Arc<Self>, String> {
        let registry = Registry::open(path).await?;
        let listener = tokio::net::TcpListener::bind(bind)
            .await
            .map_err(|e| format!("Cannot bind AI gateway: {e}"))?;
        let address = listener.local_addr().map_err(|e| e.to_string())?;
        agent.set_ai_host(registry.clone())?;
        let (shutdown, mut stop) = tokio::sync::watch::channel(());
        let this = Arc::new(Self {
            agent,
            registry,
            address,
            history: Default::default(),
            shutdown,
        });
        let router = gateway::router(Arc::downgrade(&this));
        tokio::spawn(async move {
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    let _ = stop.changed().await;
                })
                .await;
        });
        Ok(this)
    }
    /// Clear publications and observations when permanently leaving a network.
    pub async fn forget(&self, n: NetworkId) -> Result<(), String> {
        self.registry.forget(n).await?;
        self.history
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(net, _, _), _| *net != n);
        Ok(())
    }
    pub(crate) fn base(&self, n: NetworkId) -> String {
        let addr = if self.address.ip().is_unspecified() {
            SocketAddr::new(
                if self.address.is_ipv4() {
                    std::net::Ipv4Addr::LOCALHOST.into()
                } else {
                    std::net::Ipv6Addr::LOCALHOST.into()
                },
                self.address.port(),
            )
        } else {
            self.address
        };
        format!("http://{addr}/n/{n}")
    }
    pub(crate) async fn snapshot(&self, n: NetworkId) -> Result<Snapshot, String> {
        let status = self
            .agent
            .network_status(n)
            .await
            .map_err(|e| e.to_string())?;
        let base = self.base(n);
        let own = self.agent.endpoint_id();
        let mut history = self.history.lock().unwrap_or_else(|e| e.into_inner());
        let mut mine = Vec::new();
        let mut rows = Vec::new();
        let mut online = vec![own];
        let mut seen = std::collections::BTreeSet::new();
        let mut insert = |peer: EndpointId,
                          peer_name: &str,
                          meta: &tsunagi::ai::PublishedEndpoint,
                          published: bool,
                          address: Option<String>| {
            let key = (n, peer, meta.id);
            let id = hex::encode(meta.id);
            let row = EndpointRow {
                peer: peer.to_string(),
                peer_name: peer_name.into(),
                id: id.clone(),
                name: meta.name.clone(),
                badge: meta.badge,
                online: true,
                published,
                address,
                codex_status: None,
                url: format!("{base}/e/{peer}/{id}/v1"),
                models: history
                    .get(&key)
                    .map(|r| r.models.clone())
                    .unwrap_or_default(),
            };
            seen.insert(key);
            history.insert(key, row.clone());
            if peer == own {
                mine.push(row.clone());
            }
            if published {
                rows.push(row);
            }
        };
        for endpoint in self.registry.list() {
            insert(
                own,
                &self.agent.hostname(),
                &endpoint.meta,
                endpoint.networks.contains(&n.to_string()),
                Some(endpoint.address),
            );
        }
        for peer in status.peers {
            online.push(peer.endpoint_id);
            for meta in &peer.ai_endpoints {
                insert(
                    peer.endpoint_id,
                    peer.hostname.as_deref().unwrap_or("Peer"),
                    meta,
                    true,
                    None,
                );
            }
        }
        history.retain(|key, row| {
            if key.0 != n || seen.contains(key) {
                return true;
            }
            if online.contains(&key.1) {
                return false;
            }
            row.online = false;
            let mut offline = row.clone();
            for model in &mut offline.models {
                model.test.status = "Peer offline".into();
            }
            rows.push(offline);
            true
        });
        // Offline observations are disposable. Bound retention even under identity churn.
        if history.len() > 4096 {
            history.retain(|_, r| r.online);
        }
        Ok(Snapshot {
            mine,
            rows,
            gateway: format!("{base}/v1"),
        })
    }

    pub(crate) async fn invoke(
        &self,
        n: NetworkId,
        peer: EndpointId,
        call: AiCall,
        private: bool,
    ) -> Result<AiReply, String> {
        if private && peer == self.agent.endpoint_id() {
            let endpoint = self.registry.lookup(&call.endpoint())?;
            return provider::call(&self.registry.http, &endpoint, call).await;
        }
        self.agent.ai_call(n, peer, call).await
    }
    pub(crate) async fn models(
        &self,
        n: NetworkId,
        peer: EndpointId,
        id: [u8; 16],
        private: bool,
    ) -> Result<Vec<Model>, String> {
        let reply = self
            .invoke(n, peer, AiCall::Models { endpoint: id }, private)
            .await?;
        if !(200..300).contains(&reply.status) {
            return Err(format!("Provider HTTP {}", reply.status));
        }
        let value: Value = serde_json::from_slice(&gateway::collect(reply).await?)
            .map_err(|_| "Invalid model catalog")?;
        let models = value["data"].as_array().ok_or("Missing model catalog")?;
        if models.len() > 512 {
            return Err("Model catalog exceeds 512 entries".into());
        }
        let mut history = self.history.lock().unwrap_or_else(|e| e.into_inner());
        let row = history
            .get_mut(&(n, peer, id))
            .ok_or("Endpoint withdrawn")?;
        let old: HashMap<_, _> = row.models.iter().map(|m| (&m.id, &m.test)).collect();
        let mut out = Vec::new();
        for m in models {
            let id = m["id"]
                .as_str()
                .filter(|s| !s.is_empty() && s.len() <= 512 && !s.chars().any(char::is_control))
                .ok_or("Invalid upstream model id")?
                .to_owned();
            let kind = m["kind"].as_str().unwrap_or("llm");
            if kind.len() > 32 {
                return Err("Invalid model kind".into());
            }
            out.push(Model {
                test: old.get(&id).map(|t| (*t).clone()).unwrap_or_default(),
                id,
                kind: kind.into(),
            });
        }
        row.models.clone_from(&out);
        Ok(out)
    }
    /// Execute an operation on the owner-authorized local control interface.
    pub async fn command(&self, n: NetworkId, cmd: Command) -> Result<Snapshot, String> {
        let mut snapshot = self.snapshot(n).await?;
        match cmd {
            Command::List => return Ok(snapshot),
            Command::CodexStatus { id } => {
                let row = snapshot
                    .mine
                    .iter_mut()
                    .find(|r| r.id == id && r.badge == EndpointBadge::Local)
                    .ok_or("Unknown local Codex endpoint")?;
                let endpoint = self.registry.lookup(&parse_id(&id)?)?;
                row.codex_status = crate::codex::status(&endpoint).await;
                return Ok(snapshot);
            }
            Command::Save {
                id,
                name,
                codex,
                address,
                key,
            } => {
                self.registry.save(id, name, codex, address, key).await?;
                tracing::info!("AI endpoint configuration saved");
                self.announce_all().await;
            }
            Command::Delete { id } => {
                self.registry.remove(id).await?;
                tracing::info!("AI endpoint removed");
                self.announce_all().await;
            }
            Command::Publish { id, enabled } => {
                self.registry.publish(n, id, enabled).await?;
                self.agent.reannounce(n).await.map_err(|e| e.to_string())?;
                tracing::info!(network=%n,enabled,"AI publication changed");
            }
            Command::Models { peer, endpoint } => {
                self.models(
                    n,
                    peer.parse().map_err(|_| "Invalid peer id")?,
                    parse_id(&endpoint)?,
                    true,
                )
                .await?;
            }
            Command::Test {
                peer,
                endpoint,
                model,
            } => {
                let peer_id: EndpointId = peer.parse().map_err(|_| "Invalid peer id")?;
                let id = parse_id(&endpoint)?;
                let selected = snapshot
                    .mine
                    .iter()
                    .chain(&snapshot.rows)
                    .find(|r| r.peer == peer && r.id == endpoint)
                    .and_then(|r| r.models.iter().find(|m| m.id == model));
                let llm = match selected {
                    Some(m) => m.kind == "llm",
                    None => self
                        .models(n, peer_id, id, true)
                        .await?
                        .iter()
                        .any(|m| m.id == model && m.kind == "llm"),
                };
                if !llm {
                    return Err("No LLM test for this model".into());
                }
                let set = |test: Measurement| {
                    if let Some(row) = self
                        .history
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get_mut(&(n, peer_id, id))
                        && let Some(m) = row.models.iter_mut().find(|m| m.id == model)
                    {
                        m.test = test;
                    }
                };
                set(Measurement {
                    status: "Testing".into(),
                    ..Default::default()
                });
                let test = self.measure(n, peer_id, id, &model).await;
                tracing::info!(network=%n,peer=%peer,outcome=%test.status,"AI model test finished");
                set(test);
            }
        }
        self.snapshot(n).await
    }
    async fn announce_all(&self) {
        if let Ok(status) = self.agent.status().await {
            for n in status.networks {
                let _ = self.agent.reannounce(n.network_id).await;
            }
        }
    }
    async fn measure(
        &self,
        n: NetworkId,
        p: EndpointId,
        endpoint: [u8; 16],
        model: &str,
    ) -> Measurement {
        let start = Instant::now();
        let mut measurement = Measurement::default();
        let probe = async {
            let request = json!({
                "model": model,
                "messages": [{"role":"user", "content":"who are you? who made you? short answer"}],
                "stream": true, "stream_options": {"include_usage":true},
            });
            let call = AiCall::Chat {
                endpoint,
                json: request.to_string().into_bytes(),
            };
            let reply = self.invoke(n, p, call, true).await?;
            super::metrics::observe(reply, start, &mut measurement).await
        };
        let result = tokio::time::timeout(Duration::from_secs(180), probe)
            .await
            .unwrap_or_else(|_| Err("Model test timed out".into()));
        let elapsed = start.elapsed();
        measurement.latency_ms = Some(elapsed.as_millis() as u64);
        measurement.tested_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|d| d.as_secs());
        measurement.tokens_per_second = measurement
            .output_tokens
            .map(|count| count as f64 / elapsed.as_secs_f64());
        measurement.error = result.err();
        measurement.status = if measurement.error.is_some() {
            "Error"
        } else {
            "Ready"
        }
        .into();
        measurement
    }
}
impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.shutdown.send(());
    }
}
