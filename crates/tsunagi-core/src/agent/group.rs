//! Device management uses its own authenticated QUIC connection. A network
//! session makes a peer eligible for an invitation; only a verified group
//! admission authorizes any transfer of portable credentials.
use super::{Agent, Inner};
use crate::ai::{ObjectId, ProfileObject};
use crate::{
    DeviceIdentity, NetworkId, Result,
    config::*,
    identity::{
        DeviceGroup, GroupAction, GroupDevice, GroupInvite, PairingCode,
        group_book::{Book, Hash, Nonce, bytes, consent, reject},
    },
    storage::{ProfileNames, StateStore, Storage, Vault},
};
use iroh::{
    EndpointId, Signature,
    endpoint::{Connection, RecvStream, SendStream},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Weak},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{Mutex, Notify, Semaphore};
use zeroize::Zeroizing;
mod invitation;
mod private;
mod services;
pub(crate) const SERVICE_ALPN: &[u8] = services::ALPN;
use crate::identity::{Plugin, Plugins};
pub(super) use invitation::discovery;
pub(super) use private::accept_private;
pub(super) use services::accept as accept_service;

pub(crate) const ALPN: &[u8] = b"tsunagi/device-group/2";
pub(crate) const INVITATION_ALPN: &[u8] = b"tsunagi/invite/1";
const EXCHANGE: Duration = Duration::from_secs(30);
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Pending {
    peer: EndpointId,
    name: String,
    nonce: Nonce,
    book: Book,
    incoming: bool,
    accepted: bool,
    delivered: bool,
    expires: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Local {
    pub(crate) book: Book,
    previous: Option<Book>,
    pending: Vec<Pending>,
    names: BTreeMap<EndpointId, String>,
    #[serde(skip)]
    extra: invitation::Settings,
}
impl Local {
    fn offer(&mut self, peer: EndpointId, name: String) -> Result<Pending> {
        if self.book.members()?.contains_key(&peer)
            || self.pending.iter().any(|p| p.peer == peer)
            || self.pending.len() >= GROUP_MEMBER_LIMIT
        {
            return Err(reject("Device already paired or invitation pending"));
        }
        let p = Pending {
            peer,
            name,
            nonce: rand::random(),
            book: self.book.clone(),
            incoming: false,
            accepted: false,
            delivered: false,
            expires: now() + 600,
        };
        self.pending.push(p.clone());
        Ok(p)
    }
    fn known(&self, peer: EndpointId) -> bool {
        self.book.knew(peer) || self.previous.as_ref().is_some_and(|b| b.knew(peer))
    }
    pub(crate) fn save(&self, store: &StateStore) -> Result<()> {
        let value = if self.extra.is_default() {
            hex::encode(bytes(self)?)
        } else {
            format!("v2:{}", hex::encode(bytes(&(self, &self.extra))?))
        };
        store.set_setting("device_group_v1", &value)
    }
    fn fresh(id: EndpointId) -> Self {
        Self {
            book: Book::solo(id),
            previous: None,
            pending: Vec::new(),
            names: Default::default(),
            extra: Default::default(),
        }
    }
    fn single(&self) -> Result<bool> {
        Ok(self.book.members()?.len() <= 1)
    }
    fn normalize(&mut self, me: EndpointId) -> Result<()> {
        if !self.book.members()?.contains_key(&me) {
            self.previous = Some(std::mem::replace(&mut self.book, Book::solo(me)));
            self.pending.clear();
            self.names.clear();
            self.extra.clear_admissions();
        }
        self.pending.retain(|p| p.expires > now());
        self.extra.prune(self.book.digest()?, now());
        Ok(())
    }
}
#[derive(Debug)]
pub(super) struct Runtime {
    local: Mutex<Local>,
    pub(super) wake: Notify,
    permits: Arc<Semaphore>,
    bootstrap_permits: Arc<Semaphore>,
    services: services::Services,
    service_permits: Arc<Semaphore>,
    join_operation: Mutex<()>,
    ai_pushes: Arc<Semaphore>,
    exported: Mutex<Option<(i64, Hash)>>,
    live_profiles: Mutex<BTreeMap<EndpointId, (EndpointId, std::time::Instant)>>,
    code: Mutex<Option<(PairingCode, u64, Hash)>>,
    subscriptions: tokio::sync::watch::Sender<Plugins>,
    online: Mutex<BTreeMap<EndpointId, std::time::Instant>>,
}
impl Runtime {
    pub(super) async fn load(
        storage: &Storage,
        id: EndpointId,
        installed: Plugins,
    ) -> Result<Self> {
        let mut local = storage
            .with_state(move |s| match s.get_setting("device_group_v1")? {
                Some(raw) if raw.starts_with("v2:") => {
                    let data =
                        hex::decode(&raw[3..]).map_err(|_| reject("Invalid device group store"))?;
                    let (mut local, extra): (Local, invitation::Settings) =
                        postcard::from_bytes(&data)
                            .map_err(|_| reject("Unreadable device group store"))?;
                    local.extra = extra;
                    Ok(local)
                }
                Some(raw) => postcard::from_bytes(
                    &hex::decode(raw).map_err(|_| reject("Invalid device group store"))?,
                )
                .map_err(|_| reject("Unreadable device group store")),
                None => {
                    let l = Local::fresh(id);
                    l.save(s)?;
                    Ok(l)
                }
            })
            .await?;
        local.normalize(id)?;
        Ok(Self {
            subscriptions: tokio::sync::watch::channel(local.extra.plugins.available(installed)).0,
            online: Default::default(),
            local: Mutex::new(local),
            wake: Notify::new(),
            permits: Arc::new(Semaphore::new(8)),
            join_operation: Mutex::new(()),
            services: Default::default(),
            service_permits: Arc::new(Semaphore::new(8)),
            bootstrap_permits: Arc::new(Semaphore::new(4)),
            ai_pushes: Arc::new(Semaphore::new(8)),
            exported: Default::default(),
            live_profiles: Default::default(),
            code: Default::default(),
        })
    }
}
#[derive(Serialize, Deserialize)]
enum Query {
    Offer {
        nonce: Nonce,
        book: Book,
        expires: u64,
        #[serde(deserialize_with = "crate::identity::group_bounds::name")]
        name: String,
    },
    Agree {
        nonce: Nonce,
        sig: Signature,
    },
    Dismiss(Nonce),
    Roster(Book),
    Pull {
        head: Hash,
        known: Option<Hash>,
    },
    ClaimCode(
        PairingCode,
        #[serde(deserialize_with = "crate::identity::group_bounds::name")] String,
    ),
    // Additive extension: keep all existing ordinals and Vault encoding intact.
    ProfileNames {
        head: Hash,
        names: ProfileNames,
    },
    Redeem {
        code: PairingCode,
        signature: Signature,
        #[serde(deserialize_with = "crate::identity::group_bounds::name")]
        name: String,
        contact: invitation::Contact,
    },
    Receipt(Nonce),
    SyncSettings {
        head: Hash,
        known: Option<Hash>,
        vpn: bool,
    },
    CancelRequest(Nonce),
    Directory {
        head: Hash,
        contact: invitation::Contact,
    },
}
#[derive(Serialize, Deserialize)]
enum ObjectRequest {
    Index,
    Get(ObjectId),
    Write(ObjectId, u64, Option<String>),
    Push(ProfileObject),
}
#[derive(Serialize, Deserialize)]
enum PrivateRequest {
    Object(ObjectRequest),
    Service(String),
}
#[derive(Serialize, Deserialize)]
enum Reply {
    Ok,
    Error(String),
    Roster(Book),
    Vault(Hash, Vault),
    Unchanged,
    Index(
        #[serde(
            deserialize_with = "crate::identity::group_bounds::list::<_,_,{crate::config::AI_OBJECT_COUNT}>"
        )]
        Vec<(ObjectId, u64)>,
    ),
    Object(ProfileObject),
    ProfileNames(Hash, ProfileNames),
    Admission(Book, EndpointId),
    PendingApproval,
    Declined,
    Directory(
        #[serde(
            deserialize_with = "crate::identity::group_bounds::list::<_,_,{crate::config::GROUP_MEMBER_LIMIT}>"
        )]
        Vec<invitation::Contact>,
    ),
}

impl Agent {
    /// Paired devices which recently proved they are running the same profile.
    pub async fn live_ai_devices(&self, p: EndpointId) -> BTreeSet<EndpointId> {
        let mut live = self.inner.group.live_profiles.lock().await;
        live.retain(|_, (_, t)| t.elapsed() < Duration::from_secs(30));
        live.iter()
            .filter(|(_, (profile, _))| *profile == p)
            .map(|(id, _)| *id)
            .collect()
    }
    pub(crate) async fn ai_group_head(&self, peer: EndpointId) -> Result<Hash> {
        if !self.plugins().airs {
            return Err(reject("Airs is disabled on this device"));
        }
        let l = self.inner.group.local.lock().await;
        if !l.book.members()?.contains_key(&peer) {
            return Err(reject("Device is outside this group"));
        }
        l.book.digest()
    }
    async fn local_object_request(&self, p: EndpointId, request: ObjectRequest) -> Result<Reply> {
        let key = self.inner.identity.clone();
        let changed = match &request {
            ObjectRequest::Write(id, ..) => Some(id.kind),
            ObjectRequest::Push(row) => Some(row.id.kind),
            _ => None,
        };
        let reply = self
            .inner
            .storage
            .with_state(move |s| match request {
                ObjectRequest::Index => Ok(Reply::Index(s.ai_index(p)?)),
                ObjectRequest::Get(id) => Ok(Reply::Object(
                    s.ai_object(p, id)?
                        .ok_or_else(|| reject("Unknown AI object"))?,
                )),
                ObjectRequest::Write(id, expected, content) => Ok(Reply::Object(
                    s.edit_ai_object(&key, p, id, expected, content)?,
                )),
                ObjectRequest::Push(row) => {
                    s.merge_ai_object(p, &row)?;
                    Ok(Reply::Ok)
                }
            })
            .await?;
        if let Some(kind) = changed {
            let _ = self
                .inner
                .events
                .send(super::Event::AiObjectChanged { kind });
        }
        Ok(reply)
    }
    /// List revisions of the active identity without loading conversation contents.
    pub async fn ai_object_index(&self, p: EndpointId) -> Result<Vec<(ObjectId, u64)>> {
        self.inner.storage.with_state(move |s| s.ai_index(p)).await
    }
    /// Fetch the authoritative revision after a remote edit.
    pub async fn refresh_ai_object(
        &self,
        p: EndpointId,
        peer: EndpointId,
        id: ObjectId,
    ) -> Result<()> {
        if id.home != peer {
            return Err(reject("Unexpected AI writer"));
        }
        if peer == self.endpoint_id() {
            return Ok(());
        }
        let head = self.ai_group_head(peer).await?;
        let Reply::Object(row) = self
            .private_object_rpc(peer, p, head, ObjectRequest::Get(id))
            .await?
        else {
            return Err(reject("Missing AI object"));
        };
        if row.id != id {
            return Err(reject("Unexpected AI object"));
        }
        self.merge_private_object(peer, head, p, row).await
    }
    /// Read one signed local replica.
    pub async fn ai_object(&self, p: EndpointId, id: ObjectId) -> Result<Option<ProfileObject>> {
        self.inner
            .storage
            .with_state(move |s| s.ai_object(p, id))
            .await
    }
    /// Commit a conditional revision on the object's writer. A disconnected
    /// replica cannot independently finalize a competing continuation.
    pub async fn write_ai_object(
        &self,
        p: EndpointId,
        id: ObjectId,
        expected: u64,
        content: Option<String>,
    ) -> Result<ProfileObject> {
        if content.as_ref().is_some_and(|s| s.len() > AI_OBJECT_BYTES) {
            return Err(reject("AI object too large"));
        }
        let request = ObjectRequest::Write(id, expected, content);
        let reply = if id.home == self.endpoint_id() {
            self.local_object_request(p, request).await?
        } else {
            self.inner
                .storage
                .with_state(move |s| s.require_ai_profile(p))
                .await?;
            let head = self.ai_group_head(id.home).await?;
            let reply = self.private_object_rpc(id.home, p, head, request).await?;
            if let Reply::Object(row) = &reply {
                if row.id != id || Some(row.version) != expected.checked_add(1) {
                    return Err(reject("Wrong AI write confirmation"));
                }
                self.merge_private_object(id.home, head, p, row.clone())
                    .await?;
            }
            reply
        };
        let Reply::Object(row) = reply else {
            return Err(reject("Missing AI object confirmation"));
        };
        self.push_ai_revision(&row).await;
        Ok(row)
    }
    async fn push_ai_revision(&self, row: &ProfileObject) {
        if row.id.home != self.endpoint_id() {
            return;
        }
        let local = self.inner.group.local.lock().await;
        let (Ok(members), Ok(head)) = (local.book.members(), local.book.digest()) else {
            return;
        };
        for peer in members.keys().copied().filter(|p| *p != self.endpoint_id()) {
            let Ok(permit) = self.inner.group.ai_pushes.clone().try_acquire_owned() else {
                break;
            };
            let agent = self.clone();
            let row = row.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = agent
                    .private_object_rpc(peer, row.profile, head, ObjectRequest::Push(row))
                    .await;
            });
        }
    }
    async fn merge_private_object(
        &self,
        peer: EndpointId,
        head: Hash,
        p: EndpointId,
        row: ProfileObject,
    ) -> Result<()> {
        let group = self.inner.group.local.lock().await;
        if group.book.digest()? != head || !group.book.members()?.contains_key(&peer) {
            return Err(reject("AI device group changed"));
        }
        let kind = row.id.kind;
        self.inner
            .storage
            .with_state(move |s| s.merge_ai_object(p, &row))
            .await?;
        let _ = self
            .inner
            .events
            .send(super::Event::AiObjectChanged { kind });
        Ok(())
    }
    async fn sync_ai_objects(&self, peer: EndpointId, head: Hash) -> Result<()> {
        let p = self.profiles().await?.active;
        let Reply::Index(remote) = self
            .private_object_rpc(peer, p, head, ObjectRequest::Index)
            .await?
        else {
            return Err(reject("Missing AI index"));
        };
        let local: BTreeMap<_, _> = self.ai_object_index(p).await?.into_iter().collect();
        for (id, v) in remote {
            if local.get(&id).copied().unwrap_or(0) < v {
                let Reply::Object(row) = self
                    .private_object_rpc(peer, p, head, ObjectRequest::Get(id))
                    .await?
                else {
                    return Err(reject("Missing AI revision"));
                };
                if row.id != id || row.version < v {
                    return Err(reject("Wrong AI revision"));
                }
                self.merge_private_object(peer, head, p, row).await?;
            }
        }
        Ok(())
    }
    async fn group_peers(&self) -> BTreeMap<EndpointId, String> {
        let ids: Vec<_> = self.inner.networks.read().await.keys().copied().collect();
        let mut peers = BTreeMap::new();
        for id in ids {
            if let Ok(status) = self.network_status(id).await {
                for p in status.peers {
                    if p.group_version == GROUP_VERSION {
                        peers.insert(p.endpoint_id, p.hostname.unwrap_or_default());
                    }
                }
            }
        }
        peers
    }
    async fn edit_group<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Local, &DeviceIdentity, &StateStore) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let mut guard = self.inner.group.local.lock().await;
        let mut local = guard.clone();
        let key = self.inner.identity.clone();
        let (updated, value) = self
            .inner
            .storage
            .with_state(move |s| {
                local.normalize(key.endpoint_id())?;
                let value = f(&mut local, &key, s)?;
                local.normalize(key.endpoint_id())?;
                local.save(s)?;
                Ok((local, value))
            })
            .await?;
        *guard = updated;
        Ok(value)
    }
    /// Manage devices through the local agent. Profile keys and network secrets stay in the agent.
    pub async fn device_group(&self, action: GroupAction) -> Result<DeviceGroup> {
        let changed = !matches!(action, GroupAction::List);
        let peers = self.group_peers().await;
        let me = self.endpoint_id();
        match action {
            GroupAction::List => {}
            GroupAction::CreateInvitation => self.create_invitation().await?,
            GroupAction::JoinInvitation(code, plugins) => {
                self.join_invitation(code, plugins).await?
            }
            GroupAction::SetPlugin(plugin, enabled) => self.set_plugin(plugin, enabled).await?,
            GroupAction::UseCode(code) if code.expose().starts_with(PairingCode::PREFIX) => {
                self.join_invitation(code, self.plugins()).await?;
            }
            GroupAction::CreateCode => {
                let head = self.inner.group.local.lock().await.book.digest()?;
                *self.inner.group.code.lock().await =
                    Some((PairingCode::new(me)?, now() + 300, head));
            }
            GroupAction::CancelCode => {
                self.inner.group.code.lock().await.take();
            }
            GroupAction::UseCode(code) => {
                let code = PairingCode::parse(code.expose())?;
                let l = self.inner.group.local.lock().await;
                if !l.single()? {
                    return Err(reject("Leave your current device group first"));
                }
                let known: BTreeSet<_> = peers
                    .keys()
                    .copied()
                    .chain(l.book.devices())
                    .chain(l.previous.iter().flat_map(Book::devices))
                    .collect();
                drop(l);
                let mut matches = known
                    .into_iter()
                    .filter(|id| *id != me && code.identifies(*id));
                let peer=matches.next().ok_or_else(||reject("Code not found. Connect both devices to the same Tsunagi network or reconnect a previously paired device."))?;
                if matches.next().is_some() {
                    return Err(reject("Ambiguous code. Generate a new one"));
                }
                if !matches!(
                    self.group_rpc(peer, &Query::ClaimCode(code, self.hostname()))
                        .await?,
                    Reply::Ok
                ) {
                    return Err(reject("Invitation request was not accepted"));
                }
            }
            GroupAction::Invite(peer) => {
                let discovered = peers.get(&peer).cloned();
                let pending = self
                    .edit_group(move |l, _, _| {
                        let name = discovered.or_else(|| l.known(peer).then(||l.names.get(&peer).cloned().unwrap_or_default()))
                            .ok_or_else(|| reject("Choose a known device or an online device with pairing support"))?;
                        l.offer(peer,name)
                    })
                    .await?;
                if let Err(e) = self.exchange_invite(&pending).await {
                    self.edit_group(move |l, _, _| {
                        l.pending.retain(|p| p.nonce != pending.nonce);
                        Ok(())
                    })
                    .await?;
                    return Err(e);
                }
            }
            GroupAction::Accept(peer, nonce) => {
                if self.approve_invitation(peer, nonce).await? {
                    self.inner.group.wake.notify_one();
                } else {
                    let pending = self
                        .edit_group(move |l, _, _| {
                            if !l.single()?
                                || l.pending.iter().any(|p| p.accepted && p.nonce != nonce)
                            {
                                return Err(reject("Leave your current group before accepting"));
                            }
                            let p = l
                                .pending
                                .iter_mut()
                                .find(|p| p.incoming && p.peer == peer && p.nonce == nonce)
                                .ok_or_else(|| reject("Invitation expired"))?;
                            p.accepted = true;
                            Ok(p.clone())
                        })
                        .await?;
                    self.exchange_invite(&pending).await?;
                }
            }
            GroupAction::Dismiss(peer, nonce) => {
                let (legacy, outgoing) = self
                    .edit_group(move |l, _, _| {
                        let legacy = l.pending.iter().any(|p| p.peer == peer && p.nonce == nonce);
                        let outgoing = l.extra.joining(peer, nonce);
                        l.pending.retain(|p| p.peer != peer || p.nonce != nonce);
                        l.extra.dismiss(peer, nonce);
                        Ok((legacy, outgoing))
                    })
                    .await?;
                if legacy {
                    let _ = self.group_rpc(peer, &Query::Dismiss(nonce)).await;
                } else if outgoing {
                    let _ = self.group_rpc(peer, &Query::CancelRequest(nonce)).await;
                }
            }
            GroupAction::Leave => {
                self.unlink_device(me, vec![]).await?;
            }
            GroupAction::Unlink(peer) => {
                self.unlink_device(peer, vec![]).await?;
            }
            GroupAction::Revoke(peer, ids) => {
                if ids.is_empty()
                    || ids.len() > GROUP_NETWORK_LIMIT
                    || ids.iter().collect::<BTreeSet<_>>().len() != ids.len()
                {
                    return Err(reject("Choose networks to replace"));
                }
                self.unlink_device(peer, ids).await?;
            }
        }
        if changed {
            self.inner.group.wake.notify_one();
        }
        let local = self.inner.group.local.lock().await;
        let roster = local.book.members()?;
        let online = self.inner.group.online.lock().await.clone();
        let device = |id: EndpointId, fallback: Option<&String>| GroupDevice {
            id,
            name: peers.get(&id).or(fallback).cloned().unwrap_or_default(),
            online: peers.contains_key(&id)
                || online
                    .get(&id)
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(15)),
        };
        let members = roster
            .keys()
            .filter(|id| **id != me)
            .map(|id| device(*id, local.names.get(id)))
            .collect();
        let mut invites: Vec<_> = local
            .pending
            .iter()
            .filter(|p| p.expires > now())
            .map(|p| {
                Ok(GroupInvite {
                    recipients: p
                        .book
                        .members()?
                        .keys()
                        .map(|id| device(*id, local.names.get(id)))
                        .collect(),
                    nonce: p.nonce,
                    device: device(p.peer, Some(&p.name)),
                    incoming: p.incoming,
                })
            })
            .collect::<Result<_>>()?;
        invites.extend(local.extra.invites(&local.book)?);
        let identity = hex::encode(Sha256::digest(bytes(&local.book.origin)?));
        let known: BTreeSet<_> = peers
            .keys()
            .copied()
            .chain(local.book.devices())
            .chain(local.previous.iter().flat_map(Book::devices))
            .collect();
        let candidates = known
            .iter()
            .filter(|id| !roster.contains_key(*id) && !invites.iter().any(|p| p.device.id == **id))
            .map(|id| device(*id, local.names.get(id)))
            .collect();
        let head = local.book.digest()?;
        drop(local);
        let mut issued = self.inner.group.code.lock().await;
        if issued
            .as_ref()
            .is_some_and(|(_, expiry, h)| *expiry <= now() || *h != head)
        {
            issued.take();
        }
        let code = issued
            .as_ref()
            .map(|(code, expiry, _)| (code.clone(), *expiry));
        drop(issued);
        Ok(DeviceGroup {
            plugins: self.plugins(),
            identity,
            code,
            members,
            candidates,
            invites,
            networks: self
                .inner
                .storage
                .with_state(StateStore::group_networks)
                .await?,
        })
    }
    async fn unlink_device(&self, peer: EndpointId, ids: Vec<NetworkId>) -> Result<()> {
        let rotating = !ids.is_empty();
        let _life = self.inner.lifecycle.lock().await;
        self.edit_group(move |l, k, s| {
            s.remove_group_member(l, k, peer, &ids)?;
            l.pending.clear();
            Ok(())
        })
        .await?;
        if rotating {
            self.refresh_group_networks(false).await?;
        }
        Ok(())
    }
    async fn refresh_group_networks(&self, rebind: bool) -> Result<()> {
        let configured: BTreeSet<_> = self
            .inner
            .storage
            .list_networks()
            .await?
            .into_iter()
            .map(|n| n.network_id)
            .collect();
        let running: Vec<_> = self
            .inner
            .networks
            .read()
            .await
            .keys()
            .filter(|n| rebind || !configured.contains(*n))
            .copied()
            .collect();
        for net in running {
            self.stop_network_locked(net).await?;
        }
        self.resume_networks_locked().await?;
        self.inner.roster_changed.send_replace(());
        Ok(())
    }
    async fn group_rpc(&self, peer: EndpointId, query: &Query) -> Result<Reply> {
        let addr = self.group_address(peer).await;
        self.group_rpc_at(addr, query).await
    }
    async fn group_rpc_at(&self, addr: iroh::EndpointAddr, query: &Query) -> Result<Reply> {
        let alpn = if matches!(
            query,
            Query::Redeem { .. } | Query::Receipt(_) | Query::CancelRequest(_)
        ) {
            INVITATION_ALPN
        } else {
            ALPN
        };
        let result = tokio::time::timeout(EXCHANGE, async {
            let conn = self
                .endpoint()
                .connect(addr, alpn)
                .await
                .map_err(|_| reject("Device is unreachable or does not support pairing"))?;
            let (mut s, mut r) = conn
                .open_bi()
                .await
                .map_err(|_| reject("Cannot open device group stream"))?;
            write(&mut s, query, self.inner.limits.max_frame_len).await?;
            s.finish()
                .map_err(|_| reject("Cannot finish group request"))?;
            let reply = read(&mut r, self.inner.limits.max_frame_len, GROUP_BUNDLE_LIMIT).await?;
            match reply {
                Reply::Error(e) => Err(reject(&e)),
                ok => Ok(ok),
            }
        })
        .await;
        result.map_err(|_| reject("Device group request timed out"))?
    }
    async fn group_query(&self, peer: EndpointId, q: Query) -> Result<Reply> {
        match q {
            Query::Redeem {
                code,
                signature,
                name,
                contact,
            } => {
                self.redeem_invitation(peer, code, signature, name, contact)
                    .await
            }
            Query::Directory { head, contact } => self.contact_directory(peer, head, contact).await,
            Query::CancelRequest(nonce) => {
                if self
                    .inner
                    .group
                    .local
                    .lock()
                    .await
                    .extra
                    .awaiting(peer, nonce)
                {
                    self.edit_group(move |l, _, _| {
                        l.extra.dismiss(peer, nonce);
                        Ok(())
                    })
                    .await?;
                }
                Ok(Reply::Ok)
            }
            Query::Receipt(nonce) => {
                let l = self.inner.group.local.lock().await;
                if l.book.members()?.get(&peer) != Some(&nonce) {
                    return Ok(if l.extra.awaiting(peer, nonce) {
                        Reply::PendingApproval
                    } else {
                        Reply::Declined
                    });
                }
                Ok(Reply::Admission(
                    l.book.clone(),
                    self.profiles().await?.active,
                ))
            }
            Query::ProfileNames { head, names } => {
                let local = self.inner.group.local.lock().await;
                if local.book.digest()? != head || !local.book.members()?.contains_key(&peer) {
                    return Err(reject("Device is outside the current group"));
                }
                let (changed, names) = self
                    .inner
                    .storage
                    .with_state(move |s| {
                        let changed = s.merge_profile_names(names)?;
                        Ok((changed, s.profile_names()?))
                    })
                    .await?;
                if changed {
                    self.inner.roster_changed.send_replace(());
                }
                Ok(Reply::ProfileNames(head, names))
            }
            Query::ClaimCode(code, name) => {
                if code.expose().starts_with(PairingCode::PREFIX) {
                    return Err(reject("Use the invitation approval flow"));
                }
                use subtle::ConstantTimeEq;
                let mut issued = self.inner.group.code.lock().await;
                let head = issued
                    .as_ref()
                    .filter(|(valid, end, _)| {
                        *end > now()
                            && bool::from(valid.expose().as_bytes().ct_eq(code.expose().as_bytes()))
                    })
                    .map(|(_, _, h)| *h)
                    .ok_or_else(|| reject("Code expired, cancelled or already used"))?;
                self.edit_group(move |l, _, _| {
                    if l.book.digest()? != head {
                        return Err(reject("The group changed. Generate a new code"));
                    }
                    l.offer(peer, name)?;
                    Ok(())
                })
                .await?;
                issued.take();
                self.inner.group.wake.notify_one();
                Ok(Reply::Ok)
            }
            Query::Offer {
                nonce,
                book,
                expires,
                name,
            } => {
                if name.len() > 96
                    || name.chars().any(char::is_control)
                    || expires <= now()
                    || expires > now() + 660
                {
                    return Err(reject("Invalid or expired invitation"));
                }
                if !book.members()?.contains_key(&peer) {
                    return Err(reject("Inviter is outside the proposed group"));
                }
                let discovered = self.group_peers().await.contains_key(&peer);
                self.edit_group(move |l, _, _| {
                    if !discovered && !l.known(peer) {
                        return Err(reject("Unknown pairing device"));
                    }
                    if l.pending
                        .iter()
                        .any(|p| p.peer == peer && p.nonce == nonce && p.incoming)
                    {
                        return Ok(Reply::Ok);
                    }
                    if !l.single()?
                        || l.pending.len() >= GROUP_MEMBER_LIMIT
                        || l.pending.iter().any(|p| p.peer == peer)
                    {
                        return Err(reject(
                            "Device already belongs to a group or has a pending invitation",
                        ));
                    }
                    l.pending.push(Pending {
                        peer,
                        nonce,
                        book,
                        expires,
                        name,
                        incoming: true,
                        accepted: false,
                        delivered: true,
                    });
                    Ok(Reply::Ok)
                })
                .await
            }
            Query::Agree { nonce, sig } => {
                self.edit_group(move |l, k, _| {
                    if l.book.members()?.get(&peer) == Some(&nonce) {
                        return Ok(Reply::Roster(l.book.clone()));
                    }
                    let pending = l
                        .pending
                        .iter()
                        .find(|p| !p.incoming && p.peer == peer && p.nonce == nonce)
                        .ok_or_else(|| reject("Invitation cancelled or expired"))?;
                    if pending.book.digest()? != l.book.digest()? {
                        return Err(reject("Group changed; send a fresh invitation"));
                    }
                    l.book.admit(k, peer, nonce, sig)?;
                    l.names.insert(peer, pending.name.clone());
                    l.pending.retain(|p| p.nonce != nonce);
                    Ok(Reply::Roster(l.book.clone()))
                })
                .await
            }
            Query::Dismiss(nonce) => {
                self.edit_group(move |l, _, _| {
                    l.pending.retain(|p| p.peer != peer || p.nonce != nonce);
                    l.extra.dismiss(peer, nonce);
                    Ok(Reply::Ok)
                })
                .await
            }
            Query::Roster(book) => self.merge_roster(peer, book).await.map(Reply::Roster),
            Query::Pull { head, known } | Query::SyncSettings { head, known, .. } => {
                let vpn = !matches!(q, Query::SyncSettings { vpn: false, .. });
                let guard = self.inner.group.local.lock().await;
                if guard.book.digest()? != head || !guard.book.members()?.contains_key(&peer) {
                    return Err(reject("Device is outside the current group"));
                }
                let id = self.endpoint_id();
                let mut cache = self.inner.group.exported.lock().await;
                let previous = *cache;
                let (version, hash, vault) = self
                    .inner
                    .storage
                    .with_state(move |s| {
                        let version = s.group_data_version()?;
                        if vpn
                            && let Some((v, h)) = previous
                            && v == version
                            && Some(h) == known
                        {
                            return Ok((v, h, None));
                        }
                        let mut vault = s.export_vault(id)?;
                        if !vpn {
                            vault.omit_networks();
                        }
                        let hash = Sha256::digest(Zeroizing::new(bytes(&vault)?).as_slice()).into();
                        Ok((
                            s.group_data_version()?,
                            hash,
                            (Some(hash) != known).then_some(vault),
                        ))
                    })
                    .await?;
                if vpn {
                    *cache = Some((version, hash));
                }
                Ok(vault.map_or(Reply::Unchanged, |v| Reply::Vault(head, v)))
            }
        }
    }
    async fn merge_roster(&self, peer: EndpointId, other: Book) -> Result<Book> {
        let local = self.inner.group.local.lock().await;
        if local.book.origin != other.origin
            && let Some(old) = &local.previous
            && old.origin == other.origin
            && old.knew(peer)
        {
            return Ok(old.clone());
        }
        if local.book.origin != other.origin || !local.book.knew(peer) {
            return Err(reject("Different device group"));
        }
        if other.digest()? == local.book.digest()? || !local.book.members()?.contains_key(&peer) {
            return Ok(local.book.clone());
        }
        drop(local);
        self.edit_group(move |l, _, _| {
            if !l.book.members()?.contains_key(&peer) {
                return Err(reject("Device has left the group"));
            }
            l.book.merge(&other)?;
            Ok(l.book.clone())
        })
        .await
    }
    async fn exchange_invite(&self, p: &Pending) -> Result<()> {
        if !p.incoming {
            if p.delivered {
                return Ok(());
            }
            self.group_rpc(
                p.peer,
                &Query::Offer {
                    nonce: p.nonce,
                    book: p.book.clone(),
                    expires: p.expires,
                    name: self.hostname(),
                },
            )
            .await?;
            let nonce = p.nonce;
            self.edit_group(move |l, _, _| {
                if let Some(p) = l.pending.iter_mut().find(|p| p.nonce == nonce) {
                    p.delivered = true;
                }
                Ok(())
            })
            .await?;
        } else if p.accepted {
            let sig = self.inner.identity.sign(&consent(
                p.book.origin,
                p.peer,
                self.endpoint_id(),
                p.nonce,
                p.book.digest()?,
            )?);
            let Reply::Roster(book) = self
                .group_rpc(
                    p.peer,
                    &Query::Agree {
                        nonce: p.nonce,
                        sig,
                    },
                )
                .await?
            else {
                return Err(reject("Missing grant"));
            };
            let nonce = p.nonce;
            let peer = p.peer;
            self.edit_group(move |l, k, _| {
                if l.book.origin == book.origin
                    && l.book.members()?.get(&k.endpoint_id()) == Some(&nonce)
                {
                    return Ok(());
                }
                let p = l
                    .pending
                    .iter()
                    .find(|i| i.peer == peer && i.nonce == nonce && i.incoming && i.accepted)
                    .ok_or_else(|| reject("Invitation changed"))?;
                if !l.single()?
                    || book.origin != p.book.origin
                    || book.members()?.get(&k.endpoint_id()) != Some(&nonce)
                {
                    return Err(reject("Invalid admission receipt"));
                }
                l.names.insert(peer, p.name.clone());
                l.book = book;
                l.pending.clear();
                Ok(())
            })
            .await?;
        }
        Ok(())
    }
    async fn sync_device(
        &self,
        peer: EndpointId,
        book: Book,
        known: Option<Hash>,
    ) -> Result<Option<Hash>> {
        let Reply::Roster(other) = self.group_rpc(peer, &Query::Roster(book)).await? else {
            return Err(reject("Missing roster"));
        };
        let merged = self.merge_roster(peer, other).await?;
        if !merged.members()?.contains_key(&self.endpoint_id())
            || !merged.members()?.contains_key(&peer)
        {
            return Ok(None);
        }
        let head = merged.digest()?;
        let plugins = self.plugins();
        let v2 = self
            .inner
            .group
            .local
            .lock()
            .await
            .extra
            .shared_workspace
            .is_some();
        let query = if !plugins.vpn || v2 {
            Query::SyncSettings {
                head,
                known,
                vpn: plugins.vpn,
            }
        } else {
            Query::Pull { head, known }
        };
        let result = match self.group_rpc(peer, &query).await? {
            Reply::Unchanged => Ok(known),
            Reply::Vault(scope, mut vault) if scope == head => {
                let hash = Sha256::digest(Zeroizing::new(bytes(&vault)?).as_slice()).into();
                let _life = self.inner.lifecycle.lock().await;
                let local = self.inner.group.local.lock().await;
                if local.book.digest()? != head || !local.book.members()?.contains_key(&peer) {
                    return Err(reject("Group changed during synchronization"));
                }
                let id = self.endpoint_id();
                let retired = local.book.replacements();
                if plugins.vpn != self.plugins().vpn {
                    return Ok(None);
                }
                if !self.plugins().vpn {
                    vault.omit_networks();
                }
                let workspace = local.extra.shared_workspace;
                let (changed, rebind) = self
                    .inner
                    .storage
                    .with_state(move |s| {
                        let before = s.profiles()?.active;
                        let changed = s.import_vault(id, vault, retired)?;
                        if let Some(p) = workspace
                            && before != p
                            && s.profiles()?.entries.iter().any(|entry| entry.id == p)
                        {
                            s.select_profile(&crate::identity::ProfileAction::Select(p))?;
                        }
                        let rebind = s.profiles()?.active != before;
                        Ok((changed || rebind, rebind))
                    })
                    .await?;
                drop(local);
                if changed {
                    self.refresh_group_networks(rebind).await?;
                }
                Ok(Some(hash))
            }
            _ => Err(reject("Stale device catalogue")),
        }?;
        // Older /2 peers reject this optional request. Their ordinary vault and
        // roster exchange must continue; retry on later rounds after upgrades.
        let _ =
            tokio::time::timeout(Duration::from_secs(3), self.sync_profile_names(peer, head)).await;
        let _ = tokio::time::timeout(Duration::from_secs(3), self.sync_contacts(peer, head)).await;
        Ok(result)
    }
    async fn sync_profile_names(&self, peer: EndpointId, head: Hash) -> Result<()> {
        let names = self.inner.storage.with_state(|s| s.profile_names()).await?;
        let Reply::ProfileNames(scope, names) = self
            .group_rpc(peer, &Query::ProfileNames { head, names })
            .await?
        else {
            return Err(reject("Profile names are unsupported"));
        };
        let local = self.inner.group.local.lock().await;
        if scope != head
            || local.book.digest()? != head
            || !local.book.members()?.contains_key(&peer)
        {
            return Err(reject("Group changed during profile name synchronization"));
        }
        if self
            .inner
            .storage
            .with_state(move |s| s.merge_profile_names(names))
            .await?
        {
            self.inner.roster_changed.send_replace(());
        }
        Ok(())
    }
}

pub(super) fn start(agent: &Agent) {
    let weak = Arc::downgrade(&agent.inner);
    tokio::spawn(async move {
        run(weak).await;
    });
}
async fn run(weak: Weak<Inner>) {
    let mut seen = BTreeMap::new();
    let mut catalogues = tokio::task::JoinSet::new();
    let mut fetching = BTreeSet::new();
    let mut replication = tokio::task::JoinSet::new();
    let mut syncing = BTreeSet::new();
    let mut invitations = tokio::task::JoinSet::new();
    let mut exchanging = BTreeSet::new();
    let mut receipt = tokio::task::JoinSet::new();
    loop {
        let Some(inner) = weak.upgrade() else { return };
        let agent = Agent { inner };
        let local = agent.inner.group.local.lock().await.clone();
        let members = local.book.members().unwrap_or_default();
        seen.retain(|id, _| members.contains_key(id));
        while let Some(Ok(peer)) = replication.try_join_next() {
            syncing.remove(&peer);
        }
        // A dial to an offline peer may take the entire exchange timeout. Each
        // live member must still be able to finish and start its own next round.
        while let Some(Ok((peer, result))) = catalogues.try_join_next() {
            fetching.remove(&peer);
            if !members.contains_key(&peer) {
                continue;
            }
            match result {
                Ok(Some(hash)) => {
                    seen.insert(peer, hash);
                    agent
                        .inner
                        .group
                        .online
                        .lock()
                        .await
                        .insert(peer, std::time::Instant::now());
                    if syncing.len() < GROUP_MEMBER_LIMIT && syncing.insert(peer) {
                        let agent = agent.clone();
                        replication.spawn(async move {
                            agent.sync_services(peer).await;
                            peer
                        });
                    }
                }
                Ok(None) => {
                    seen.remove(&peer);
                }
                Err(_) => {}
            }
        }
        for peer in members
            .keys()
            .copied()
            .filter(|p| *p != agent.endpoint_id())
        {
            if fetching.len() >= GROUP_MEMBER_LIMIT || !fetching.insert(peer) {
                continue;
            }
            let agent = agent.clone();
            let book = local.book.clone();
            let known = seen.get(&peer).copied();
            catalogues.spawn(async move { (peer, agent.sync_device(peer, book, known).await) });
        }
        while let Some(Ok(peer)) = invitations.try_join_next() {
            exchanging.remove(&peer);
        }
        for pending in local.pending.into_iter().filter(|p| p.expires > now()) {
            if exchanging.len() >= GROUP_MEMBER_LIMIT || !exchanging.insert(pending.peer) {
                continue;
            }
            let agent = agent.clone();
            invitations.spawn(async move {
                let _ = agent.exchange_invite(&pending).await;
                pending.peer
            });
        }
        let _ = receipt.try_join_next();
        if local.extra.has_join_request() && receipt.is_empty() {
            let agent = agent.clone();
            receipt.spawn(async move {
                let _ = agent.collect_receipt().await;
            });
        }
        tokio::select! {
            _=agent.inner.shutdown.wait()=>return,
            _=agent.inner.group.wake.notified()=>{},
            _=tokio::time::sleep(Duration::from_secs(3))=>{},
        }
    }
}
pub(super) fn accept(inner: &Arc<Inner>, conn: Connection) {
    let bootstrap = conn.alpn() == INVITATION_ALPN;
    let permits = if bootstrap {
        &inner.group.bootstrap_permits
    } else {
        &inner.group.permits
    };
    let Ok(permit) = permits.clone().try_acquire_owned() else {
        return;
    };
    let a = Agent {
        inner: inner.clone(),
    };
    tokio::spawn(async move {
        let _permit = permit;
        let work = async {
            let peer = conn.remote_id();
            let known = {
                let local = a.inner.group.local.lock().await;
                local.book.knew(peer)
                    || local.pending.iter().any(|p| p.peer == peer)
                    || local.previous.as_ref().is_some_and(|b| b.knew(peer))
            };
            if !bootstrap && !known && !a.group_peers().await.contains_key(&peer) {
                return Err(reject("Unknown pairing device"));
            }
            let (mut s, mut r) = conn
                .accept_bi()
                .await
                .map_err(|_| reject("Missing group stream"))?;
            let q: Query = read(
                &mut r,
                a.inner.limits.max_frame_len,
                if bootstrap { 4096 } else { GROUP_BUNDLE_LIMIT },
            )
            .await?;
            if bootstrap
                != matches!(
                    q,
                    Query::Redeem { .. } | Query::Receipt(_) | Query::CancelRequest(_)
                )
            {
                return Err(reject("An invitation is required"));
            }
            let reply = a
                .group_query(peer, q)
                .await
                .unwrap_or_else(|e| Reply::Error(e.to_string()));
            write(&mut s, &reply, a.inner.limits.max_frame_len).await?;
            s.finish().map_err(|_| reject("Incomplete group reply"))?;
            let _ = s.stopped().await;
            Ok::<_, crate::Error>(())
        };
        tokio::select! {_=a.inner.shutdown.wait()=>{},_=tokio::time::timeout(EXCHANGE,work)=>{}}
    });
}
async fn write<T: Serialize>(s: &mut SendStream, value: &T, limit: usize) -> Result<()> {
    let data = Zeroizing::new(bytes(value)?);
    if limit < 4 || data.len() > GROUP_BUNDLE_LIMIT {
        return Err(reject("Device group message too large"));
    }
    crate::proto::write_frame(s, &(data.len() as u32).to_be_bytes(), limit).await?;
    for chunk in data.chunks(limit) {
        crate::proto::write_frame(s, chunk, limit).await?;
    }
    Ok(())
}
async fn read<T: DeserializeOwned>(r: &mut RecvStream, limit: usize, max: usize) -> Result<T> {
    let header = crate::proto::read_frame(r, 4).await?;
    let size = u32::from_be_bytes(
        header
            .try_into()
            .map_err(|_| reject("Invalid group frame"))?,
    ) as usize;
    if size == 0 || size > max {
        return Err(reject("Device group message too large"));
    }
    let mut data = Zeroizing::new(Vec::new());
    while data.len() < size {
        let chunk =
            Zeroizing::new(crate::proto::read_frame(r, limit.min(size - data.len())).await?);
        if chunk.is_empty() {
            return Err(reject("Empty group frame"));
        }
        data.extend_from_slice(&chunk);
    }
    postcard::from_bytes(&data).map_err(|_| reject("Invalid device group message"))
}
