use crate::{Registry, gateway, registry::parse_id};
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
    ForProfile {
        expected: String,
        command: Box<Command>,
    },
    /// Route an edit to a serving device through the authenticated profile channel.
    OnDevice {
        peer: String,
        command: Box<Command>,
    },
    ScanCodex,
    ScanClaude,
    Share {
        id: String,
        network: NetworkId,
        enabled: bool,
    },
    Workspace,
    /// Enable or disable this device's local OpenAI route for a visible endpoint.
    Api {
        peer: String,
        endpoint: String,
        enabled: bool,
    },
    CodexStatus {
        id: String,
    },
    Save {
        id: Option<String>,
        name: String,
        codex: bool,
        #[serde(default)]
        cli: crate::codex_cli::CliKind,
        #[serde(default)]
        selection: Option<String>,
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
    #[serde(default)]
    pub cli: crate::codex_cli::CliKind,
    pub online: bool,
    pub published: bool,
    pub address: Option<String>,
    #[serde(default)]
    pub publications: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codex_status: Option<crate::codex_cli::CliStatus>,
    pub url: String,
    #[serde(default)]
    pub api_url: Option<String>,
    pub models: Vec<Model>,
}
impl EndpointRow {
    /// Presentation key available to this viewer. Network announcements disclose only the adapter class.
    pub fn provider(&self, owned: bool) -> &'static str {
        match self.badge {
            EndpointBadge::Remote => "http",
            EndpointBadge::Local if owned => self.cli.binary(),
            EndpointBadge::Local => "cli",
        }
    }
}
/// Snapshot for a single network. Credentials are excluded.
#[derive(Clone, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct Snapshot {
    #[serde(default)]
    pub profile: String,
    #[serde(default)]
    pub device: String,
    #[serde(default)]
    pub devices: Vec<(String, String)>,
    #[serde(default)]
    pub networks: Vec<(NetworkId, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_key: Option<String>,
    #[serde(default)]
    pub installations: Vec<(String, crate::codex_cli::CliStatus)>,
    pub mine: Vec<EndpointRow>,
    pub rows: Vec<EndpointRow>,
    pub gateway: String,
    #[serde(default)]
    pub local_api: Option<String>,
    #[serde(default)]
    pub api_error: Option<String>,
}

#[derive(Copy, Clone)]
pub(crate) struct Scope {
    pub profile: EndpointId,
    pub network: Option<NetworkId>,
}
type Route = (EndpointId, Option<NetworkId>, EndpointId, [u8; 16]);
/// Owns the agent's HTTP gateway, its provider registry and per-network observations.
pub struct Service {
    pub(crate) conversations: crate::conversation::Runtime,
    pub(crate) agent: Agent,
    pub(crate) registry: Arc<Registry>,
    pub(crate) availability: crate::availability::Monitor,
    owner_keys: Mutex<BTreeMap<EndpointId, String>>,
    owner_address: SocketAddr,
    pub(crate) edits: tokio::sync::Mutex<Option<EndpointId>>,
    pub(crate) broker: crate::broker::Broker,
    pub(crate) local_api: crate::local_api::LocalApi,
    history: Mutex<BTreeMap<Route, EndpointRow>>,
    shutdown: tokio::sync::watch::Sender<()>,
}
impl Service {
    pub(crate) fn workspace_token(&self, p: EndpointId) -> String {
        self.owner_keys
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(p)
            .or_insert_with(|| hex::encode(rand::random::<[u8; 32]>()))
            .clone()
    }
    pub(crate) fn loopback_only(&self) -> bool {
        self.local_api.loopback_only()
    }
    /// Bind the native API and install the provider host without starting a GUI.
    pub async fn open(agent: Agent, path: PathBuf, bind: SocketAddr) -> Result<Arc<Self>, String> {
        let profiles = agent.profiles().await.map_err(|e| e.to_string())?;
        let registry = Registry::open(
            path.clone(),
            (profiles.entries.len() == 1).then_some(profiles.active),
        )
        .await?;
        let local_api = crate::local_api::LocalApi::open(path, bind).await?;
        let private = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let owner_address = private.local_addr().map_err(|e| e.to_string())?;

        let (shutdown, _) = tokio::sync::watch::channel(());
        let this = Arc::new(Self {
            conversations: crate::conversation::Runtime::new(),
            agent,
            registry,
            local_api,
            owner_address,
            availability: Default::default(),
            owner_keys: Default::default(),
            edits: Default::default(),
            broker: Default::default(),
            history: Default::default(),
            shutdown,
        });
        this.agent
            .set_ai_host(Arc::new(crate::owner::Host(Arc::downgrade(&this))))?;
        crate::conversation::start(&this);
        crate::availability::start(&this);
        let owner_router = gateway::owner_router(Arc::downgrade(&this));
        let mut private_stop = this.shutdown.subscribe();
        tokio::spawn(async move {
            let _ = axum::serve(private, owner_router)
                .with_graceful_shutdown(async move {
                    let _ = private_stop.changed().await;
                })
                .await;
        });
        crate::local_api::LocalApi::start(&this);
        // Restore only explicit opt-ins; a port conflict must not stop mesh connectivity.
        let _ = this.local_api.reconcile(profiles.active).await;
        Ok(this)
    }
    /// Clear publications and observations when permanently leaving a network.
    pub async fn forget(&self, n: NetworkId) -> Result<(), String> {
        let profile = self.active_profile().await?;
        {
            let mut repaired = self.edits.lock().await;
            *repaired = None;
            self.registry.forget(profile, n).await?;
        }
        self.recover_descriptions(profile).await?;
        self.history
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(p, net, _, _), _| *p != profile || *net != Some(n));
        Ok(())
    }
    pub(crate) fn base(&self, n: NetworkId) -> String {
        let addr = self.local_api.address();
        format!("http://{addr}/n/{n}")
    }
    pub(crate) async fn snapshot(&self, scope: Scope) -> Result<Snapshot, String> {
        let mut snapshot = self.inventory(scope).await?;
        for row in snapshot.mine.iter_mut().chain(&mut snapshot.rows) {
            if let Some(models) = self.availability.models(scope.profile, &row.peer, &row.id) {
                row.online &= !models.is_empty();
            }
        }
        Ok(snapshot)
    }
    pub(crate) async fn inventory(&self, scope: Scope) -> Result<Snapshot, String> {
        let Scope {
            profile,
            network: n,
        } = scope;
        let (api_address, api_grants, api_error) = self.local_api.info(profile).await;
        let devices = self
            .agent
            .device_group(tsunagi::identity::GroupAction::List)
            .await
            .map_err(|e| e.to_string())?
            .members;
        self.recover_descriptions(profile).await?;
        let remote = self.remote_endpoints(profile).await?;
        let statuses = if let Some(n) = n {
            self.agent
                .network_status(n)
                .await
                .ok()
                .into_iter()
                .collect()
        } else {
            self.agent
                .status()
                .await
                .map_err(|e| e.to_string())?
                .networks
        };
        let base = n
            .map(|n| self.base(n))
            .unwrap_or_else(|| self.workspace_base(profile, None));
        let own = self.agent.endpoint_id();
        let networks = self
            .agent
            .list_networks()
            .await
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|n| (n.network_id, n.name.as_str().to_owned()))
            .collect();
        let live = self.agent.live_ai_devices(profile).await;
        let mut history = self.history.lock().unwrap_or_else(|e| e.into_inner());
        let mut mine = Vec::new();
        let mut rows = Vec::new();
        let mut online = vec![own];
        let mut seen = std::collections::BTreeSet::new();
        let mut insert = |peer: EndpointId,
                          peer_name: &str,
                          meta: &tsunagi::ai::PublishedEndpoint,
                          published: bool,
                          address: Option<String>,
                          publications: Vec<String>,
                          cli| {
            let key = (profile, n, peer, meta.id);
            let id = hex::encode(meta.id);
            let shared_base = (n.is_none() && published)
                .then(|| {
                    publications
                        .first()
                        .and_then(|v| v.parse().ok())
                        .map(|network| self.base(network))
                })
                .flatten();
            let base = shared_base.as_deref().unwrap_or(&base);
            let row = EndpointRow {
                peer: peer.to_string(),
                peer_name: peer_name.into(),
                id: id.clone(),
                name: meta.name.clone(),
                badge: meta.badge,
                cli,
                online: true,
                published,
                address,
                publications,
                codex_status: None,
                api_url: api_grants
                    .iter()
                    .find(|g| g.peer == peer && g.endpoint == meta.id)
                    .map(|g| format!("http://{api_address}/api/{}/v1", g.alias)),
                url: format!("{base}/e/{peer}/{id}/v1"),
                models: history
                    .get(&key)
                    .map(|r| r.models.clone())
                    .unwrap_or_default(),
            };
            seen.insert(key);
            history.insert(key, row.clone());
            if peer == own
                || remote
                    .iter()
                    .any(|(host, object, ..)| *host == peer && object.id == meta.id)
            {
                mine.push(row.clone());
            }
            if published {
                rows.push(row);
            }
        };
        for endpoint in self.registry.list(profile) {
            insert(
                own,
                &self.agent.hostname(),
                &endpoint.meta,
                n.is_some_and(|n| endpoint.networks.contains(&n.to_string())),
                Some(endpoint.address),
                endpoint.networks.into_iter().collect(),
                endpoint.cli,
            );
        }
        for (host, meta, networks, address, cli) in &remote {
            if let Some(device) = devices.iter().find(|d| d.id == *host) {
                insert(
                    *host,
                    &device.name,
                    meta,
                    n.is_some_and(|n| networks.contains(&n.to_string())),
                    address.clone(),
                    networks.iter().cloned().collect(),
                    *cli,
                );
            }
        }
        let mut advertised = std::collections::BTreeSet::new();
        for (network, peer) in statuses
            .into_iter()
            .flat_map(|s| s.peers.into_iter().map(move |peer| (s.network_id, peer)))
        {
            online.push(peer.endpoint_id);
            for meta in &peer.ai_endpoints {
                if !advertised.insert((peer.endpoint_id, meta.id))
                    || remote
                        .iter()
                        .any(|(host, m, ..)| *host == peer.endpoint_id && m.id == meta.id)
                {
                    continue;
                }
                insert(
                    peer.endpoint_id,
                    peer.hostname.as_deref().unwrap_or("Peer"),
                    meta,
                    true,
                    None,
                    vec![network.to_string()],
                    Default::default(),
                );
            }
        }
        history.retain(|key, row| {
            if key.0 != profile || key.1 != n || seen.contains(key) {
                return true;
            }
            if n.is_none() || online.contains(&key.2) {
                return false;
            }
            row.online = false;
            let mut offline = row.clone();
            for model in &mut offline.models {
                model.test.status = "Peer offline".into();
            }
            if offline.published {
                rows.push(offline);
            }
            true
        });
        // Offline observations are disposable. Bound retention even under identity churn.
        if history.len() > 4096 {
            history.retain(|_, r| r.online);
        }
        for row in &mut mine {
            if row.peer != own.to_string() {
                row.online = devices
                    .iter()
                    .any(|d| d.id.to_string() == row.peer && live.contains(&d.id));
            }
        }
        // Keep local opt-ins removable even after their serving peer disappears.
        // These offline placeholders grant no authority: invoke still validates the live owner/network.
        if n.is_none() {
            for grant in &api_grants {
                let peer = grant.peer.to_string();
                let id = hex::encode(grant.endpoint);
                if mine
                    .iter()
                    .chain(&rows)
                    .any(|r| r.peer == peer && r.id == id)
                {
                    continue;
                }
                let url = format!("http://{api_address}/api/{}/v1", grant.alias);
                rows.push(EndpointRow {
                    peer_name: devices
                        .iter()
                        .find(|d| d.id == grant.peer)
                        .map(|d| d.name.clone())
                        .unwrap_or_else(|| peer[..12].to_owned()),
                    peer,
                    id,
                    name: grant.alias.clone(),
                    badge: EndpointBadge::Remote,
                    cli: Default::default(),
                    online: false,
                    published: false,
                    address: None,
                    publications: vec![],
                    codex_status: None,
                    api_url: Some(url.clone()),
                    url,
                    models: vec![],
                });
            }
        }
        Ok(Snapshot {
            profile: profile.to_string(),
            device: own.to_string(),
            devices: devices
                .into_iter()
                .map(|d| (d.id.to_string(), d.name))
                .collect(),
            workspace_key: None,
            installations: vec![],
            networks,
            mine,
            rows,
            gateway: format!("{base}/v1"),
            local_api: (!api_grants.is_empty()).then(|| format!("http://{api_address}/api/v1")),
            api_error,
        })
    }

    pub(crate) async fn invoke(
        &self,
        scope: Scope,
        peer: EndpointId,
        call: AiCall,
        private: bool,
    ) -> Result<AiReply, String> {
        self.invoke_session(scope, peer, call, private, None).await
    }

    pub(crate) async fn invoke_session(
        &self,
        scope: Scope,
        peer: EndpointId,
        call: AiCall,
        private: bool,
        chat: Option<[u8; 16]>,
    ) -> Result<AiReply, String> {
        let Scope {
            profile,
            network: n,
        } = scope;
        if self.active_profile().await? != profile {
            return Err("Active profile changed".into());
        }
        if private && peer != self.agent.endpoint_id() {
            let id = tsunagi::ai::ObjectId {
                kind: tsunagi::ai::ObjectKind::Endpoint,
                home: peer,
                id: call.endpoint(),
            };
            if self
                .agent
                .ai_object(profile, id)
                .await
                .map_err(|e| e.to_string())?
                .is_some_and(|o| o.content.is_some())
            {
                let request = match chat {
                    Some(chat) => crate::owner::Request::InferSession(call, chat),
                    None => crate::owner::Request::Infer(call),
                };
                return self.owner_call(profile, peer, request).await;
            }
        }
        if private && peer == self.agent.endpoint_id() {
            let endpoint = self.registry.lookup(profile, &call.endpoint())?;
            return self.serve_endpoint(profile, &endpoint, call, chat).await;
        }
        let network = match n {
            Some(network) => network,
            None if private => self
                .agent
                .status()
                .await
                .map_err(|e| e.to_string())?
                .networks
                .into_iter()
                .filter(|network| {
                    network.peers.iter().any(|session| {
                        session.endpoint_id == peer
                            && session.ai_endpoints.iter().any(|e| e.id == call.endpoint())
                    })
                })
                .map(|s| s.network_id)
                .min()
                .ok_or("Endpoint is no longer shared on an active network")?,
            None => return Err("Choose a network for shared endpoints".into()),
        };
        self.agent.ai_call(network, peer, call).await
    }
    pub(crate) async fn models(
        &self,
        scope: Scope,
        peer: EndpointId,
        id: [u8; 16],
        private: bool,
    ) -> Result<Vec<Model>, String> {
        let Scope {
            profile,
            network: n,
        } = scope;
        let reply = self
            .invoke(scope, peer, AiCall::Models { endpoint: id }, private)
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
            .get_mut(&(profile, n, peer, id))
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
        self.scoped_command(Some(n), cmd).await
    }
    fn workspace_base(&self, profile: EndpointId, n: Option<NetworkId>) -> String {
        let prefix = format!("http://{}/p/{profile}", self.owner_address);
        n.map_or_else(|| prefix.clone(), |n| format!("{prefix}/n/{n}"))
    }
    /// Identity currently selected on this device.
    pub async fn active_profile(&self) -> Result<EndpointId, String> {
        Ok(self
            .agent
            .profiles()
            .await
            .map_err(|e| e.to_string())?
            .active)
    }
    /// Manage identity-owned services even when the profile has no active networks.
    pub async fn scoped_command(
        &self,
        n: Option<NetworkId>,
        cmd: Command,
    ) -> Result<Snapshot, String> {
        if !self.agent.plugins().airs {
            return Err("Airs is disabled on this device".into());
        }
        let scope = Scope {
            profile: self
                .agent
                .profiles()
                .await
                .map_err(|e| e.to_string())?
                .active,
            network: n,
        };
        let cmd = if let Command::ForProfile { expected, command } = cmd {
            if expected != scope.profile.to_string() {
                return Err("Active profile changed. Reopen this endpoint.".into());
            }
            *command
        } else {
            cmd
        };
        let mut snapshot = self.snapshot(scope).await?;
        match cmd {
            Command::ForProfile { .. } => return Err("Unexpected nested profile scope".into()),
            Command::List => return Ok(snapshot),
            Command::Api {
                peer,
                endpoint,
                enabled,
            } => {
                let selected = snapshot
                    .mine
                    .iter()
                    .chain(&snapshot.rows)
                    .find(|r| r.peer == peer && r.id == endpoint);
                if enabled && selected.is_none() {
                    return Err("Endpoint is not available in the active profile".into());
                }
                let name = selected.map_or("provider", |r| r.name.as_str());
                self.local_api
                    .set(
                        scope.profile,
                        peer.parse().map_err(|_| "Invalid peer id")?,
                        parse_id(&endpoint)?,
                        name,
                        enabled,
                    )
                    .await?;
                return self.snapshot(scope).await;
            }
            Command::Workspace => {
                snapshot.gateway = format!("{}/v1", self.workspace_base(scope.profile, n));
                snapshot.workspace_key = Some(
                    self.workspace_token(snapshot.profile.parse().map_err(|_| "Invalid profile")?),
                );
                return Ok(snapshot);
            }
            Command::OnDevice { peer, command } => {
                let p = snapshot.profile.parse().map_err(|_| "Invalid profile")?;
                let host = peer.parse().map_err(|_| "Invalid device")?;
                let deleting = if let Command::Delete { id } = command.as_ref() {
                    Some(id.clone())
                } else {
                    None
                };
                let cmd = crate::owner::Edit::from_command(*command)?;
                let result = if host == self.agent.endpoint_id() {
                    self.edit_owner(p, n, cmd).await?
                } else {
                    let reply = self
                        .owner_call(p, host, crate::owner::Request::Edit(n, cmd))
                        .await?;
                    serde_json::from_slice(&gateway::collect(reply).await?)
                        .map_err(|_| "Invalid device response")?
                };
                if let Some(id) = deleting {
                    self.local_api
                        .set(p, host, parse_id(&id)?, "provider", false)
                        .await?;
                }
                if let Some(row) = result.record {
                    self.agent
                        .refresh_ai_object(p, host, row)
                        .await
                        .map_err(|e| e.to_string())?;
                }
                let mut view = self.snapshot(scope).await?;
                result.apply(&mut view, host);
                return Ok(view);
            }
            cmd @ (Command::Save { .. }
            | Command::Delete { .. }
            | Command::Share { .. }
            | Command::Publish { .. }
            | Command::CodexStatus { .. }
            | Command::ScanCodex
            | Command::ScanClaude) => {
                let p = snapshot.profile.parse().map_err(|_| "Invalid profile")?;
                let deleting = if let Command::Delete { id } = &cmd {
                    Some(id.clone())
                } else {
                    None
                };
                let result = self
                    .edit_owner(p, n, crate::owner::Edit::from_command(cmd)?)
                    .await?;
                let mut view = self.snapshot(scope).await?;
                if let Some(id) = deleting {
                    self.local_api
                        .set(
                            p,
                            self.agent.endpoint_id(),
                            parse_id(&id)?,
                            "provider",
                            false,
                        )
                        .await?;
                    view = self.snapshot(scope).await?;
                }
                result.apply(&mut view, self.agent.endpoint_id());
                return Ok(view);
            }
            Command::Models { peer, endpoint } => {
                self.models(
                    scope,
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
                        .models(scope, peer_id, id, true)
                        .await?
                        .iter()
                        .any(|m| m.id == model && m.kind == "llm"),
                };
                if !llm {
                    return Err("No LLM test for this model".into());
                }
                let profile = snapshot.profile.parse().map_err(|_| "Invalid profile")?;
                let set = |test: Measurement| {
                    if let Some(row) = self
                        .history
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get_mut(&(profile, n, peer_id, id))
                        && let Some(m) = row.models.iter_mut().find(|m| m.id == model)
                    {
                        m.test = test;
                    }
                };
                set(Measurement {
                    status: "Testing".into(),
                    ..Default::default()
                });
                let test = self.measure(scope, peer_id, id, &model).await;
                tracing::info!(network=?n,peer=%peer,outcome=%test.status,"AI model test finished");
                set(test);
            }
        }
        self.snapshot(scope).await
    }
    pub(crate) async fn announce_all(&self) {
        if let Ok(status) = self.agent.status().await {
            for n in status.networks {
                let _ = self.agent.reannounce(n.network_id).await;
            }
        }
    }
    async fn measure(
        &self,
        scope: Scope,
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
            let reply = self.invoke(scope, p, call, true).await?;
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
