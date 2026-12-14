//! Owner-only operations use the paired-device channel. Public inference has
//! no management verbs, and durable endpoint descriptions contain no tokens.
use crate::codex_cli::CliKind;
use crate::{
    Command, Service, Snapshot,
    broker::{Job, Outcome},
    codex_cli::CliStatus,
    provider,
    registry::parse_id,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, sync::Weak};
use tsunagi::{
    NetworkId,
    ai::{
        AiCall, AiHost, AiReply, EndpointBadge, ObjectId, ObjectKind, PublishedEndpoint,
        ReplyFuture,
    },
    iroh_types::EndpointId,
};

#[derive(Serialize, Deserialize)]
pub(crate) enum Request {
    Infer(AiCall),
    InferSession(AiCall, [u8; 16]),
    Edit(Option<NetworkId>, Edit),
    Fold(crate::conversation::FoldEvent),
}
#[derive(Serialize, Deserialize)]
pub(crate) enum Edit {
    Save {
        id: Option<String>,
        name: String,
        cli: Option<CliKind>,
        selection: Option<String>,
        address: String,
        key: Option<String>,
    },
    Share(String, NetworkId, bool),
    Publish(String, bool),
    Delete(String),
    Status(String),
    Scan(CliKind),
}
impl Edit {
    pub(crate) fn from_command(cmd: Command) -> Result<Self, String> {
        Ok(match cmd {
            Command::Save {
                id,
                name,
                codex,
                cli,
                selection,
                address,
                key,
            } => Self::Save {
                id,
                name,
                cli: codex.then_some(cli),
                selection,
                address,
                key,
            },
            Command::Share {
                id,
                network,
                enabled,
            } => Self::Share(id, network, enabled),
            Command::Publish { id, enabled } => Self::Publish(id, enabled),
            Command::Delete { id } => Self::Delete(id),
            Command::CodexStatus { id } => Self::Status(id),
            Command::ScanCodex => Self::Scan(CliKind::Codex),
            Command::ScanClaude => Self::Scan(CliKind::Claude),
            _ => return Err("Unsupported device edit".into()),
        })
    }
}
#[derive(Default, Serialize, Deserialize)]
pub(crate) struct EditResult {
    pub(crate) record: Option<ObjectId>,
    installs: Vec<(String, CliStatus)>,
    status: Option<(String, Option<CliStatus>)>,
}
impl EditResult {
    pub(crate) fn apply(self, s: &mut Snapshot, host: EndpointId) {
        s.installations = self.installs;
        if let Some((id, status)) = self.status
            && let Some(row) = s
                .mine
                .iter_mut()
                .find(|r| r.id == id && r.peer == host.to_string())
        {
            row.codex_status = status;
        }
    }
}
type Description = (PublishedEndpoint, BTreeSet<String>, Option<String>, CliKind);
pub(crate) struct Host(pub Weak<Service>);
impl std::fmt::Debug for Host {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Profile AI host")
    }
}
impl AiHost for Host {
    fn published(&self, _: NetworkId) -> Vec<PublishedEndpoint> {
        vec![]
    }
    fn call(&self, _: NetworkId, _: AiCall) -> ReplyFuture<'_> {
        Box::pin(async { Err("Missing profile scope".into()) })
    }
    fn published_for(&self, p: EndpointId, n: NetworkId) -> Vec<PublishedEndpoint> {
        self.0
            .upgrade()
            .map(|s| {
                s.registry
                    .list(p)
                    .into_iter()
                    .filter(|e| {
                        e.networks.contains(&n.to_string())
                            && s.availability
                                .published(p, s.agent.endpoint_id(), e.meta.id)
                    })
                    .map(|e| e.meta)
                    .collect()
            })
            .unwrap_or_default()
    }
    fn call_for(&self, p: EndpointId, n: NetworkId, call: AiCall) -> ReplyFuture<'_> {
        Box::pin(async move {
            let s = self.0.upgrade().ok_or("AI service stopped")?;
            let endpoint = s.registry.lookup(p, &call.endpoint())?;
            if !endpoint.networks.contains(&n.to_string()) {
                return Err("Endpoint withdrawn".into());
            }
            s.serve_observed(p, &endpoint, call, None).await
        })
    }
    fn profile_call(&self, p: EndpointId, request: String) -> ReplyFuture<'_> {
        Box::pin(async move {
            let s = self.0.upgrade().ok_or("AI service stopped")?;
            match serde_json::from_str(&request).map_err(|_| "Invalid profile operation")? {
                Request::Fold(event) => {
                    crate::conversation::folds::receive(&s, p, event)?;
                    Ok(provider::one(serde_json::Value::Null))
                }
                Request::Infer(call) => {
                    let endpoint = s.registry.lookup(p, &call.endpoint())?;
                    s.serve_observed(p, &endpoint, call, None).await
                }
                Request::InferSession(call, chat) => {
                    let endpoint = s.registry.lookup(p, &call.endpoint())?;
                    s.serve_observed(p, &endpoint, call, Some(chat)).await
                }
                Request::Edit(n, cmd) => {
                    // A remote Codex selection must resolve on the user's desktop.
                    if matches!(
                        &cmd,
                        Edit::Save {
                            selection: Some(_),
                            ..
                        }
                    ) {
                        return Err("Use a discovered CLI installation".into());
                    }
                    if let Edit::Save {
                        cli: Some(_),
                        key: Some(_),
                        ..
                    } = &cmd
                    {
                        return Err("Remote worker credentials are not accepted".into());
                    }
                    let result = s.edit_owner(p, n, cmd).await?;
                    Ok(provider::one(
                        serde_json::to_value(result).map_err(|_| "Invalid owner reply")?,
                    ))
                }
            }
        })
    }
}
impl Service {
    async fn serve_observed(
        &self,
        p: EndpointId,
        endpoint: &crate::Endpoint,
        call: AiCall,
        chat: Option<[u8; 16]>,
    ) -> Result<AiReply, String> {
        if matches!(call, AiCall::Models { .. })
            && let Some(reply) =
                self.availability
                    .catalog(p, self.agent.endpoint_id(), endpoint.meta.id)
        {
            return Ok(reply);
        }
        self.serve_endpoint(p, endpoint, call, chat).await
    }
    pub(crate) async fn serve_endpoint(
        &self,
        p: EndpointId,
        endpoint: &crate::Endpoint,
        call: AiCall,
        chat: Option<[u8; 16]>,
    ) -> Result<AiReply, String> {
        if !self.agent.plugins().airs {
            return Err("Airs is disabled on this device".into());
        }
        let result = match (&call, endpoint.meta.badge) {
            (AiCall::Models { .. }, EndpointBadge::Local) => {
                provider::call_session(&self.registry.http, endpoint, call.clone(), chat).await
            }
            (AiCall::Chat { json, .. }, EndpointBadge::Local) => {
                crate::codex::chat(endpoint, json, chat).await
            }
            _ => return provider::call_session(&self.registry.http, endpoint, call, chat).await,
        };
        if !matches!(&result,Err(error) if error=="CLI worker refused connection") {
            return result;
        }
        let recovered = {
            let _guard = self.edits.lock().await;
            let mut current = self.registry.lookup(p, &endpoint.meta.id)?;
            if current.address == endpoint.address && current.key == endpoint.key {
                let Outcome::Started { address, key } = self
                    .broker
                    .request(Job::Start {
                        selection: current.selection.clone(),
                        cli: current.cli,
                    })
                    .await?
                else {
                    return Err("Missing restarted worker".into());
                };
                self.registry
                    .save(
                        p,
                        Some(hex::encode(current.meta.id)),
                        current.meta.name.clone(),
                        Some((current.cli, current.selection.clone())),
                        address.clone(),
                        Some(key.clone()),
                    )
                    .await?;
                current.address = address;
                current.key = Some(key);
            }
            current
        };
        provider::call_session(&self.registry.http, &recovered, call, chat).await
    }
    /// Handle a local tray worker message on the protected agent IPC socket.
    pub fn worker_message(&self, raw: &str) -> Result<String, String> {
        if !self.agent.plugins().airs {
            return Err("Airs is disabled on this device".into());
        }
        let msg = serde_json::from_str(raw).map_err(|_| "Invalid worker request")?;
        serde_json::to_string(&self.broker.message(msg)?)
            .map_err(|_| "Invalid worker response".into())
    }
    pub(crate) async fn owner_call(
        &self,
        p: EndpointId,
        peer: EndpointId,
        request: Request,
    ) -> Result<AiReply, String> {
        self.agent
            .profile_ai_call(
                p,
                peer,
                serde_json::to_string(&request).map_err(|_| "Cannot encode profile operation")?,
            )
            .await
    }
    pub(crate) async fn edit_owner(
        &self,
        p: EndpointId,
        n: Option<NetworkId>,
        cmd: Edit,
    ) -> Result<EditResult, String> {
        let mut result = EditResult::default();
        let mut repaired = self.edits.lock().await;
        if !matches!(&cmd, Edit::Scan(_) | Edit::Status(_)) {
            *repaired = None;
        }
        match cmd {
            Edit::Save {
                id,
                name,
                cli,
                selection,
                mut address,
                mut key,
            } => {
                let mut selection = selection.unwrap_or_else(|| address.clone());
                if let Some(kind) = cli
                    && key.is_none()
                {
                    if let Some(id) = &id
                        && let Ok(old) = self.registry.lookup(p, &parse_id(id)?)
                        && old.meta.badge == EndpointBadge::Local
                        && old.cli == kind
                        && (address == old.address || address.is_empty())
                    {
                        selection = old.selection;
                        address = old.address;
                        key = old.key;
                    } else {
                        let Outcome::Started {
                            address: worker,
                            key: token,
                        } = self
                            .broker
                            .request(Job::Start {
                                selection: address,
                                cli: kind,
                            })
                            .await?
                        else {
                            return Err("Missing worker".into());
                        };
                        address = worker;
                        key = Some(token);
                    }
                }
                let id = self
                    .registry
                    .save(p, id, name, cli.map(|kind| (kind, selection)), address, key)
                    .await?;
                result.record = Some(self.describe(p, id).await?);
            }
            Edit::Delete(id) => {
                self.registry.remove(p, id.clone()).await?;
                result.record = Some(self.describe(p, parse_id(&id)?).await?);
            }
            Edit::Share(id, network, enabled) => {
                if enabled
                    && !self
                        .agent
                        .list_networks()
                        .await
                        .map_err(|e| e.to_string())?
                        .iter()
                        .any(|n| n.network_id == network)
                {
                    return Err("Serving device has no such network in this profile".into());
                }
                self.registry
                    .publish(p, network, id.clone(), enabled)
                    .await?;
                result.record = Some(self.describe(p, parse_id(&id)?).await?);
            }
            Edit::Publish(id, enabled) => {
                self.registry
                    .publish(
                        p,
                        n.ok_or("Choose a network to publish to")?,
                        id.clone(),
                        enabled,
                    )
                    .await?;
                result.record = Some(self.describe(p, parse_id(&id)?).await?);
            }
            Edit::Status(id) => {
                let e = self.registry.lookup(p, &parse_id(&id)?)?;
                result.status = Some((id, crate::codex::status(&e).await));
            }
            Edit::Scan(cli) => {
                let Outcome::Scanned(list) = self.broker.request(Job::Scan { cli }).await? else {
                    return Err("Missing discovery result".into());
                };
                result.installs = list;
            }
        }
        if let Some(object) = result.record {
            self.availability
                .invalidate(p, self.agent.endpoint_id(), object.id);
            self.announce_all().await;
        }
        Ok(result)
    }
    async fn describe(&self, p: EndpointId, id: [u8; 16]) -> Result<ObjectId, String> {
        let object = ObjectId {
            kind: ObjectKind::Endpoint,
            home: self.agent.endpoint_id(),
            id,
        };
        let original = self
            .agent
            .ai_object(p, object)
            .await
            .map_err(|e| e.to_string())?;
        let value = self
            .registry
            .lookup(p, &id)
            .ok()
            .map(|e| {
                let address = (e.meta.badge == EndpointBadge::Remote).then_some(e.address);
                serde_json::to_string(&(e.meta, e.networks, address, e.cli))
            })
            .transpose()
            .map_err(|_| "Cannot encode endpoint description")?;
        if original.as_ref().and_then(|r| r.content.as_ref()) != value.as_ref() {
            self.agent
                .write_ai_object(p, object, original.map_or(0, |r| r.version), value)
                .await
                .map_err(|e| e.to_string())?;
        }
        Ok(object)
    }
    pub(crate) async fn recover_descriptions(&self, p: EndpointId) -> Result<(), String> {
        let mut repaired = self.edits.lock().await;
        if *repaired == Some(p) {
            return Ok(());
        }
        let mut ids: BTreeSet<_> = self
            .registry
            .list(p)
            .into_iter()
            .map(|e| e.meta.id)
            .collect();
        for (obj, _) in self
            .agent
            .ai_object_index(p)
            .await
            .map_err(|e| e.to_string())?
        {
            if obj.kind == ObjectKind::Endpoint && obj.home == self.agent.endpoint_id() {
                ids.insert(obj.id);
            }
        }
        for id in ids {
            self.describe(p, id).await?;
        }
        *repaired = Some(p);
        Ok(())
    }
    pub(crate) async fn remote_endpoints(
        &self,
        p: EndpointId,
    ) -> Result<
        Vec<(
            EndpointId,
            PublishedEndpoint,
            BTreeSet<String>,
            Option<String>,
            CliKind,
        )>,
        String,
    > {
        let mut rows = Vec::new();
        for (id, _) in self
            .agent
            .ai_object_index(p)
            .await
            .map_err(|e| e.to_string())?
        {
            if id.kind != ObjectKind::Endpoint || id.home == self.agent.endpoint_id() {
                continue;
            }
            if let Some(value) = self
                .agent
                .ai_object(p, id)
                .await
                .map_err(|e| e.to_string())?
                .and_then(|r| r.content)
            {
                let (meta, nets, addr, cli): Description = serde_json::from_str(&value)
                    .map_err(|_| "Invalid saved endpoint description")?;
                if meta.valid() && meta.id == id.id {
                    rows.push((id.home, meta, nets, addr, cli));
                }
            }
        }
        Ok(rows)
    }
}
