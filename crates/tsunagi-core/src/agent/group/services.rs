//! Admit application traffic against the current signed roster on a separate connection.
use super::*;
use crate::mesh::{GroupPeer, GroupService};
use std::sync::RwLock;

pub(in crate::agent) const ALPN: &[u8] = b"tsunagi/group-service/1";
#[derive(Debug)]
pub(super) struct Services(RwLock<BTreeMap<&'static str, Arc<dyn GroupService>>>);
#[derive(Debug)]
struct AirsObjects;
impl GroupService for AirsObjects {
    fn protocol(&self) -> &'static str {
        "airs.objects"
    }
    fn wire_version(&self) -> u16 {
        1
    }
    fn synchronize<'a>(
        &'a self,
        agent: &'a Agent,
        peer: GroupPeer,
    ) -> crate::BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            if agent.plugins().airs {
                let head = agent.ai_group_head(peer.device).await?;
                agent.sync_ai_objects(peer.device, head).await?;
            }
            Ok(())
        })
    }
}
impl Default for Services {
    fn default() -> Self {
        let airs: Arc<dyn GroupService> = Arc::new(AirsObjects);
        Self(RwLock::new(BTreeMap::from([(airs.protocol(), airs)])))
    }
}
impl Services {
    fn get(&self, protocol: &str) -> Result<Arc<dyn GroupService>> {
        self.0
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(protocol)
            .cloned()
            .ok_or_else(|| reject("Service is disabled or unsupported"))
    }
}
#[derive(Serialize, Deserialize)]
struct Header<'a> {
    head: Hash,
    protocol: &'a str,
    version: u16,
}

impl Agent {
    /// Mount a service on this running agent. Duplicate names are rejected.
    pub fn register_group_service(&self, service: Arc<dyn GroupService>) -> Result<()> {
        let id = service.protocol();
        if id.is_empty()
            || id.len() > 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
        {
            return Err(reject("Invalid service namespace"));
        }
        let mut services = self
            .inner
            .group
            .services
            .0
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if services.contains_key(id) || services.len() >= crate::config::GROUP_SERVICE_LIMIT {
            return Err(reject("Service already registered or registry full"));
        }
        services.insert(id, service);
        self.inner.group.wake.notify_one();
        Ok(())
    }
    /// Unmount a service locally.
    pub fn unregister_group_service(&self, protocol: &str) {
        self.inner
            .group
            .services
            .0
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(protocol);
    }
    async fn group_scope(&self, peer: EndpointId) -> Result<(GroupPeer, Hash)> {
        let local = self.inner.group.local.lock().await;
        if !local.book.members()?.contains_key(&peer) {
            return Err(reject("Device is outside this group"));
        }
        Ok((
            GroupPeer {
                device: peer,
                group: Sha256::digest(bytes(&local.book.origin)?).into(),
            },
            local.book.digest()?,
        ))
    }
    /// Resolve an endpoint to its own-device principal from the signed local roster.
    /// An external network peer has no private-group principal here.
    pub async fn group_principal(&self, peer: EndpointId) -> Option<GroupPeer> {
        self.group_scope(peer).await.ok().map(|(p, _)| p)
    }
    /// Call a mounted service on an authenticated member, with the local wire version.
    pub async fn call_group_service(
        &self,
        peer: EndpointId,
        protocol: &str,
        body: &[u8],
    ) -> Result<Vec<u8>> {
        let svc = self.inner.group.services.get(protocol)?;
        let limit = self
            .inner
            .limits
            .max_frame_len
            .min(crate::config::GROUP_SERVICE_BYTES);
        if body.len() > limit {
            return Err(reject("Service request too large"));
        }
        let (_, head) = self.group_scope(peer).await?;
        let addr = self.group_address(peer).await;
        let work = async {
            let conn = self
                .endpoint()
                .connect(addr, ALPN)
                .await
                .map_err(|_| reject("Service peer unreachable"))?;
            let (mut send, mut recv) = conn
                .open_bi()
                .await
                .map_err(|_| reject("Service stream unavailable"))?;
            let header = Header {
                head,
                protocol,
                version: svc.wire_version(),
            };
            crate::proto::write_frame(&mut send, &bytes(&header)?, 256).await?;
            let ready = crate::proto::read_frame(&mut recv, 1).await?;
            if ready != [1]
                || self.group_scope(peer).await?.1 != head
                || !Arc::ptr_eq(&svc, &self.inner.group.services.get(protocol)?)
            {
                return Err(reject("Service request declined"));
            }
            crate::proto::write_frame(&mut send, body, limit).await?;
            send.finish().map_err(|_| reject("Service disconnected"))?;
            let reply = crate::proto::read_frame(&mut recv, limit).await?;
            if self.group_scope(peer).await?.1 != head
                || !Arc::ptr_eq(&svc, &self.inner.group.services.get(protocol)?)
            {
                return Err(reject("Service authorization changed"));
            }
            Ok(reply)
        };
        tokio::select! {_=self.inner.shutdown.wait()=>Err(crate::Error::Stopped), result=tokio::time::timeout(EXCHANGE,work)=>result.map_err(|_|reject("Service request timed out"))?}
    }
    pub(super) async fn sync_services(&self, peer: EndpointId) {
        let Ok((principal, _)) = self.group_scope(peer).await else {
            return;
        };
        let services: Vec<_> = self
            .inner
            .group
            .services
            .0
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        let mut tasks = tokio::task::JoinSet::new();
        for service in services {
            let agent = self.clone();
            tasks.spawn(async move {
                let _ = tokio::time::timeout(
                    Duration::from_secs(90),
                    service.synchronize(&agent, principal),
                )
                .await;
            });
        }
        while tasks.join_next().await.is_some() {}
    }
}

pub(in crate::agent) fn accept(inner: &Arc<Inner>, conn: Connection) {
    let Ok(permit) = inner.group.service_permits.clone().try_acquire_owned() else {
        return;
    };
    let agent = Agent {
        inner: inner.clone(),
    };
    tokio::spawn(async move {
        let _permit = permit;
        let work = async {
            let peer = conn.remote_id();
            let (principal, head) = agent.group_scope(peer).await?;
            let (mut send, mut recv) = conn
                .accept_bi()
                .await
                .map_err(|_| reject("Missing service stream"))?;
            let raw = crate::proto::read_frame(&mut recv, 256).await?;
            let header: Header<'_> =
                postcard::from_bytes(&raw).map_err(|_| reject("Invalid service header"))?;
            let service = agent.inner.group.services.get(header.protocol)?;
            if header.head != head || header.version != service.wire_version() {
                return Err(reject("Service version or roster differs"));
            }
            crate::proto::write_frame(&mut send, &[1], 1).await?;
            let limit = agent
                .inner
                .limits
                .max_frame_len
                .min(crate::config::GROUP_SERVICE_BYTES);
            let request = Zeroizing::new(crate::proto::read_frame(&mut recv, limit).await?);
            if agent.group_scope(peer).await?.1 != head
                || !Arc::ptr_eq(&service, &agent.inner.group.services.get(header.protocol)?)
            {
                return Err(reject("Service authorization changed"));
            }
            let response = Zeroizing::new(service.receive(principal, &request).await?);
            if agent.group_scope(peer).await?.1 != head
                || !Arc::ptr_eq(&service, &agent.inner.group.services.get(header.protocol)?)
            {
                return Err(reject("Service authorization changed"));
            }
            crate::proto::write_frame(&mut send, &response, limit).await?;
            send.finish()
                .map_err(|_| reject("Service reply interrupted"))?;
            let _ = send.stopped().await;
            Ok::<_, crate::Error>(())
        };
        tokio::select! {_=agent.inner.shutdown.wait()=>{},_=tokio::time::timeout(EXCHANGE,work)=>{}}
    });
}
