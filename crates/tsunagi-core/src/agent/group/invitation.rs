//! Bootstrap a group over iroh before either device belongs to a VPN.
use super::*;
use crate::identity::group_book::Origin;
use iroh::{EndpointAddr, RelayUrl};
use std::net::SocketAddr;
use subtle::ConstantTimeEq;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Contact {
    peer: EndpointId,
    #[serde(deserialize_with = "crate::identity::group_bounds::list::<_,_,8>")]
    ips: Vec<SocketAddr>,
    relay: Option<RelayUrl>,
}

impl Contact {
    fn local(agent: &Agent) -> Self {
        let addr = agent.endpoint_addr();
        let bound = agent.local_addr();
        let ips = addr
            .ip_addrs()
            .chain(bound.ip_addrs())
            .copied()
            .filter(|s| !s.ip().is_unspecified() && s.port() != 0)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .take(8)
            .collect();
        Self {
            peer: agent.endpoint_id(),
            ips,
            relay: addr.relay_urls().next().cloned(),
        }
    }

    fn addr(&self) -> EndpointAddr {
        let mut addr = EndpointAddr::new(self.peer);
        for ip in &self.ips {
            addr = addr.with_ip_addr(*ip);
        }
        if let Some(relay) = &self.relay {
            addr = addr.with_relay_url(relay.clone());
        }
        addr
    }
}

// The bearer token is distinct from the seat nonce that appears in the public roster.
#[derive(Serialize, Deserialize)]
struct Ticket {
    contact: Contact,
    origin: Origin,
    head: Hash,
    seat: Nonce,
    token: [u8; 32],
}
impl Ticket {
    fn decode(code: &PairingCode) -> Result<Self> {
        let raw = code
            .expose()
            .strip_prefix(PairingCode::PREFIX)
            .ok_or_else(|| reject("Paste a Tsunagi invitation"))?;
        let data = Zeroizing::new(
            data_encoding::BASE64URL_NOPAD
                .decode(raw.as_bytes())
                .map_err(|_| reject("Invalid invitation"))?,
        );
        postcard::from_bytes(&data).map_err(|_| reject("Invalid invitation"))
    }
}
impl Drop for Ticket {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.token);
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Claim {
    name: String,
    peer: EndpointId,
    seat: Nonce,
    head: Hash,
    signature: Signature,
    expires: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Joining {
    issuer: EndpointId,
    seat: Nonce,
    origin: Origin,
    plugins: Plugins,
}
#[derive(Clone, Default, Debug, Serialize, Deserialize)]
pub(super) struct Settings {
    pub(super) plugins: Plugins,
    pub(super) shared_workspace: Option<EndpointId>,
    claims: Vec<Claim>,
    joining: Option<Joining>,
}
impl Settings {
    pub(super) fn is_default(&self) -> bool {
        self.plugins == Plugins::default()
            && self.shared_workspace.is_none()
            && self.claims.is_empty()
            && self.joining.is_none()
    }
    pub(super) fn has_join_request(&self) -> bool {
        self.joining.is_some()
    }
    pub(super) fn joining(&self, peer: EndpointId, seat: Nonce) -> bool {
        self.joining
            .as_ref()
            .is_some_and(|j| j.issuer == peer && j.seat == seat)
    }

    pub(super) fn awaiting(&self, peer: EndpointId, seat: Nonce) -> bool {
        self.claims
            .iter()
            .any(|c| c.peer == peer && c.seat == seat && c.expires > now())
    }
    pub(super) fn clear_admissions(&mut self) {
        self.claims.clear();
        self.joining = None;
        self.shared_workspace = None;
    }
    pub(super) fn prune(&mut self, head: Hash, time: u64) {
        self.claims.retain(|c| c.head == head && c.expires > time);
    }
    pub(super) fn dismiss(&mut self, peer: EndpointId, seat: Nonce) {
        self.claims.retain(|c| c.peer != peer || c.seat != seat);
        if self
            .joining
            .as_ref()
            .is_some_and(|j| j.issuer == peer && j.seat == seat)
        {
            self.joining = None;
        }
    }
    pub(super) fn invites(&self, book: &Book) -> Result<Vec<GroupInvite>> {
        let head = book.digest()?;
        let mut invites: Vec<_> = self
            .claims
            .iter()
            .filter(|c| c.head == head && c.expires > now())
            .map(|c| GroupInvite {
                device: GroupDevice {
                    id: c.peer,
                    name: c.name.clone(),
                    online: false,
                },
                incoming: true,
                nonce: c.seat,
                recipients: vec![],
            })
            .collect();
        if let Some(j) = &self.joining {
            invites.push(GroupInvite {
                device: GroupDevice {
                    id: j.issuer,
                    name: String::new(),
                    online: false,
                },
                incoming: false,
                nonce: j.seat,
                recipients: vec![],
            });
        }
        Ok(invites)
    }
}

impl Agent {
    /// Currently subscribed plug-ins on this device.
    pub fn plugins(&self) -> Plugins {
        *self.inner.group.subscriptions.borrow()
    }

    pub(super) async fn create_invitation(&self) -> Result<()> {
        let local = self.inner.group.local.lock().await;
        let head = local.book.digest()?;
        let ticket = Ticket {
            contact: Contact::local(self),
            origin: local.book.origin,
            head,
            seat: rand::random(),
            token: rand::random(),
        };
        let code = PairingCode::ticket(&Zeroizing::new(bytes(&ticket)?))?;
        drop(local);
        *self.inner.group.code.lock().await = Some((code, now() + 300, head));
        Ok(())
    }

    async fn remember_contact(&self, contact: &Contact) -> Result<()> {
        let peer = contact.peer;
        let data = bytes(contact)?;
        if data.len() > 2048 {
            return Err(reject("Device contact is too large"));
        }
        if self.inner.storage.group_contact(peer).await.as_ref() != Some(&data) {
            self.inner.storage.cache_group_contact(peer, data).await;
        }
        Ok(())
    }

    pub(in crate::agent) async fn group_candidates(&self) -> Result<Vec<EndpointAddr>> {
        let ids = self.inner.group.local.lock().await.book.members()?;
        let mut contacts = Vec::new();
        for peer in ids.keys().copied().filter(|id| *id != self.endpoint_id()) {
            contacts.push(self.group_address(peer).await);
        }
        Ok(contacts)
    }

    pub(in crate::agent) async fn group_address(&self, peer: EndpointId) -> EndpointAddr {
        self.inner
            .storage
            .group_contact(peer)
            .await
            .and_then(|data| postcard::from_bytes::<Contact>(&data).ok())
            .filter(|c| c.peer == peer)
            .map_or_else(|| EndpointAddr::new(peer), |c| c.addr())
    }

    pub(super) async fn join_invitation(&self, code: PairingCode, plugins: Plugins) -> Result<()> {
        let _operation = self.inner.group.join_operation.lock().await;
        let ticket = Ticket::decode(&code)?;
        let issuer = ticket.contact.peer;
        if issuer == self.endpoint_id() {
            return Err(reject("This invitation belongs to this device"));
        }
        {
            let l = self.inner.group.local.lock().await;
            if !l.single()? || l.extra.joining.is_some() || !l.pending.is_empty() {
                return Err(reject(
                    "This device is paired or already has a pending invitation",
                ));
            }
        }
        let signature = self.inner.identity.sign(&consent(
            ticket.origin,
            issuer,
            self.endpoint_id(),
            ticket.seat,
            ticket.head,
        )?);
        let request = Query::Redeem {
            code,
            signature,
            name: self.hostname(),
            contact: Contact::local(self),
        };
        self.remember_contact(&ticket.contact).await?;
        let joining = Joining {
            issuer,
            seat: ticket.seat,
            origin: ticket.origin,
            plugins,
        };
        self.edit_group(move |l, _, _| {
            if !l.single()? || l.extra.joining.is_some() || !l.pending.is_empty() {
                return Err(reject("Another pairing is in progress"));
            }
            l.extra.joining = Some(joining);
            Ok(())
        })
        .await?;
        if !matches!(
            self.group_rpc_at(ticket.contact.addr(), &request).await?,
            Reply::Ok
        ) {
            return Err(reject("Invalid invitation reply"));
        }
        self.inner.group.wake.notify_one();
        Ok(())
    }

    pub(super) async fn redeem_invitation(
        &self,
        peer: EndpointId,
        code: PairingCode,
        signature: Signature,
        name: String,
        contact: Contact,
    ) -> Result<Reply> {
        if contact.peer != peer || peer == self.endpoint_id() {
            return Err(reject("Invitation device mismatch"));
        }
        let mut slot = self.inner.group.code.lock().await;
        let (_, expires, head) = slot
            .as_ref()
            .filter(|(valid, end, _)| {
                *end > now()
                    && bool::from(valid.expose().as_bytes().ct_eq(code.expose().as_bytes()))
            })
            .ok_or_else(|| reject("Invitation expired or already used"))?;
        let ticket = Ticket::decode(&code)?;
        let head = *head;
        let expires = *expires;
        let seat = ticket.seat;
        peer.verify(
            &consent(ticket.origin, self.endpoint_id(), peer, seat, head)?,
            &signature,
        )
        .map_err(|_| reject("Invalid device consent"))?;
        self.edit_group(move |l, _, _| {
            if l.book.digest()? != head
                || l.book.members()?.contains_key(&peer)
                || l.extra.claims.len() >= GROUP_MEMBER_LIMIT
                || l.extra.claims.iter().any(|c| c.peer == peer)
            {
                return Err(reject("Group changed or device already invited"));
            }
            l.extra.claims.push(Claim {
                name,
                peer,
                seat,
                head,
                signature,
                expires,
            });
            Ok(())
        })
        .await?;
        slot.take();
        drop(slot);
        self.remember_contact(&contact).await?;
        Ok(Reply::Ok)
    }

    pub(super) async fn approve_invitation(&self, peer: EndpointId, nonce: Nonce) -> Result<bool> {
        if !self
            .inner
            .group
            .local
            .lock()
            .await
            .extra
            .claims
            .iter()
            .any(|c| c.peer == peer && c.seat == nonce)
        {
            return Ok(false);
        }
        self.edit_group(move |l, k, _| {
            let c = l
                .extra
                .claims
                .iter()
                .find(|c| c.peer == peer && c.seat == nonce)
                .ok_or_else(|| reject("Invitation expired"))?
                .clone();
            l.book.admit(k, peer, nonce, c.signature)?;
            l.names.insert(peer, c.name);
            Ok(true)
        })
        .await
    }

    pub(super) async fn collect_receipt(&self) -> Result<()> {
        let _operation = self.inner.group.join_operation.lock().await;
        let Some(j) = self.inner.group.local.lock().await.extra.joining.clone() else {
            return Ok(());
        };
        let (book, workspace) = match self.group_rpc(j.issuer, &Query::Receipt(j.seat)).await? {
            Reply::Admission(book, workspace) => (book, workspace),
            Reply::PendingApproval => return Ok(()),
            Reply::Declined => {
                return self
                    .edit_group(move |l, _, _| {
                        l.extra.dismiss(j.issuer, j.seat);
                        Ok(())
                    })
                    .await;
            }
            _ => return Err(reject("Missing admission")),
        };
        if book.origin != j.origin
            || book.members()?.get(&self.endpoint_id()) != Some(&j.seat)
            || !book.members()?.contains_key(&j.issuer)
        {
            return Err(reject("Invalid admission"));
        }
        let _life = self.inner.lifecycle.lock().await;
        self.edit_group(move |l, _, _| {
            if !l.single()?
                || !l
                    .extra
                    .joining
                    .as_ref()
                    .is_some_and(|p| p.seat == j.seat && p.issuer == j.issuer)
            {
                return Err(reject("Invitation changed"));
            }
            l.book = book;
            l.extra.joining = None;
            l.extra.shared_workspace = Some(workspace);
            l.extra.plugins = j.plugins;
            Ok(())
        })
        .await?;
        self.apply_plugins(j.plugins).await
    }

    pub(super) async fn contact_directory(
        &self,
        peer: EndpointId,
        head: Hash,
        contact: Contact,
    ) -> Result<Reply> {
        let local = self.inner.group.local.lock().await;
        let members = local.book.members()?;
        if contact.peer != peer || local.book.digest()? != head || !members.contains_key(&peer) {
            return Err(reject("Group changed"));
        }
        drop(local);
        self.remember_contact(&contact).await?;
        let mut contacts = vec![Contact::local(self)];
        for id in members
            .keys()
            .copied()
            .filter(|id| *id != peer && *id != self.endpoint_id())
        {
            if let Some(data) = self.inner.storage.group_contact(id).await
                && let Ok(c) = postcard::from_bytes::<Contact>(&data)
                && c.peer == id
            {
                contacts.push(c);
            }
        }
        Ok(Reply::Directory(contacts))
    }

    pub(super) async fn sync_contacts(&self, peer: EndpointId, head: Hash) -> Result<()> {
        let Reply::Directory(contacts) = self
            .group_rpc(
                peer,
                &Query::Directory {
                    head,
                    contact: Contact::local(self),
                },
            )
            .await?
        else {
            return Ok(());
        };
        let local = self.inner.group.local.lock().await;
        let members = local.book.members()?;
        if local.book.digest()? != head || !members.contains_key(&peer) {
            return Err(reject("Group changed"));
        }
        drop(local);
        for contact in contacts {
            if contact.peer != self.endpoint_id()
                && members.contains_key(&contact.peer)
                && (contact.peer == peer
                    || self
                        .inner
                        .storage
                        .group_contact(contact.peer)
                        .await
                        .is_none())
            {
                self.remember_contact(&contact).await?;
            }
        }
        Ok(())
    }

    pub(super) async fn set_plugin(&self, plugin: Plugin, enabled: bool) -> Result<()> {
        if enabled && !self.inner.config.installed_plugins.enabled(plugin) {
            return Err(reject("Install the plugin before enabling it"));
        }
        let _life = self.inner.lifecycle.lock().await;
        let next = self
            .edit_group(move |l, _, _| {
                match plugin {
                    Plugin::Vpn => l.extra.plugins.vpn = enabled,
                    Plugin::Airs => l.extra.plugins.airs = enabled,
                }
                Ok(l.extra.plugins)
            })
            .await?;
        self.apply_plugins(next).await
    }

    async fn apply_plugins(&self, next: Plugins) -> Result<()> {
        let next = next.available(self.inner.config.installed_plugins);
        let previous = self.inner.group.subscriptions.send_replace(next);
        let ids: Vec<_> = self.inner.networks.read().await.keys().copied().collect();
        if previous.vpn != next.vpn {
            for id in ids {
                self.stop_network_locked(id).await?;
            }
            self.resume_networks_locked().await?;
        } else if previous.airs != next.airs {
            for id in ids {
                self.reannounce(id).await?;
            }
        }
        self.inner.group.wake.notify_one();
        self.inner.roster_changed.send_replace(());
        Ok(())
    }
}
impl Inner {
    pub(in crate::agent) fn plugins(&self) -> Plugins {
        *self.group.subscriptions.borrow()
    }
}

/// Re-evaluate the signed roster on discovery refreshes. The VPN handshake
/// still proves the network secret before accepting any of these candidates.
pub(in crate::agent) fn discovery(agent: &Agent) -> Arc<dyn crate::discovery::NetworkDiscovery> {
    Arc::new(PairedDevices(Arc::downgrade(&agent.inner)))
}
#[derive(Debug)]
struct PairedDevices(Weak<Inner>);
impl crate::discovery::NetworkDiscovery for PairedDevices {
    fn name(&self) -> &str {
        "paired-devices"
    }
    fn publish<'a>(
        &'a self,
        _: crate::identity::DiscoveryKey,
        _: EndpointAddr,
    ) -> crate::BoxFuture<'a, Result<()>> {
        Box::pin(async { Ok(()) })
    }
    fn unpublish<'a>(
        &'a self,
        _: crate::identity::DiscoveryKey,
        _: EndpointId,
    ) -> crate::BoxFuture<'a, Result<()>> {
        Box::pin(async { Ok(()) })
    }
    fn resolve<'a>(
        &'a self,
        _: crate::identity::DiscoveryKey,
    ) -> crate::BoxFuture<'a, Result<Vec<crate::discovery::Candidate>>> {
        Box::pin(async move {
            let inner = self.0.upgrade().ok_or(crate::Error::Stopped)?;
            Ok(Agent { inner }
                .group_candidates()
                .await?
                .into_iter()
                .map(|addr| {
                    crate::discovery::Candidate::new(
                        addr,
                        crate::discovery::CandidateSource::Bootstrap,
                    )
                })
                .collect())
        })
    }
}
