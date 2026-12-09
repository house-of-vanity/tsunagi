//! A network-scoped QUIC socket over Tsunagi's existing opaque relay links.
//! Only the two endpoints see stream bytes. Relays forward regular envelopes.
use super::{Inner, Shutdown, ai};
use crate::{
    NetworkId,
    dataplane::{relay::PeerLink, transport::PacketLink},
};
use bytes::Bytes;
use iroh::{
    Endpoint, EndpointAddr, EndpointId, TransportAddr,
    endpoint::{
        Connection, presets,
        transports::{CustomEndpoint, CustomSender, CustomTransport, RecvInfo, Transmit},
    },
};
use iroh_base::CustomAddr;
use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex, Weak},
    task::{Context, Poll},
};
use tokio::sync::{OnceCell, mpsc};

pub(super) const PROTOCOL: &str = "tsunagi/ai/1";
// Private to this virtual socket. Addresses never enter discovery.
const ADDR_KIND: u64 = 0x74736e67;

fn addr(peer: EndpointId) -> CustomAddr {
    CustomAddr::from_parts(ADDR_KIND, peer.as_bytes())
}

#[derive(Debug)]
struct Transport {
    addresses: n0_watcher::Watchable<Vec<CustomAddr>>,
    local: CustomAddr,
    peers: arc_swap::ArcSwap<HashMap<[u8; 32], Arc<PeerLink>>>,
    incoming: Mutex<mpsc::Receiver<(EndpointId, Bytes)>>,
}

// Each transport belongs to exactly one network and one virtual endpoint.
#[derive(Clone, Debug)]
struct Socket(Arc<Transport>);
impl CustomTransport for Socket {
    fn bind(&self) -> io::Result<Box<dyn CustomEndpoint>> {
        Ok(Box::new(self.clone()))
    }
}
impl CustomEndpoint for Socket {
    fn watch_local_addrs(&self) -> n0_watcher::Direct<Vec<CustomAddr>> {
        self.0.addresses.watch()
    }
    fn create_sender(&self) -> Arc<dyn CustomSender> {
        self.0.clone()
    }
    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        metas: &mut [noq_udp::RecvMeta],
        info: &mut [RecvInfo],
    ) -> Poll<io::Result<usize>> {
        let mut rx = self.0.incoming.lock().unwrap_or_else(|e| e.into_inner());
        let mut count = 0;
        for ((buf, meta), info) in bufs.iter_mut().zip(metas).zip(info) {
            match rx.poll_recv(cx) {
                Poll::Pending if count == 0 => return Poll::Pending,
                Poll::Pending => break,
                Poll::Ready(None) => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                Poll::Ready(Some((peer, bytes))) => {
                    if bytes.is_empty() || bytes.len() > buf.len() {
                        // Discard a malformed datagram and poll again on the next turn.
                        cx.waker().wake_by_ref();
                        break;
                    }
                    buf[..bytes.len()].copy_from_slice(&bytes);
                    *meta = noq_udp::RecvMeta::default();
                    meta.len = bytes.len();
                    meta.stride = bytes.len();
                    *info = RecvInfo::new(addr(peer), Some(self.0.local.clone()));
                    count += 1;
                }
            }
        }
        if count == 0 {
            Poll::Pending
        } else {
            Poll::Ready(Ok(count))
        }
    }
}

impl CustomSender for Transport {
    fn is_valid_send_addr(&self, dest: &CustomAddr) -> bool {
        dest.id() == ADDR_KIND && dest.data().len() == 32
    }
    fn poll_send(
        &self,
        _: &mut Context<'_>,
        dest: &CustomAddr,
        _: Option<&CustomAddr>,
        tx: &Transmit<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.is_valid_send_addr(dest) {
            return Poll::Ready(Err(io::ErrorKind::InvalidInput.into()));
        }
        let links = self.peers.load();
        if let Some(link) = links.get(dest.data()) {
            let size = tx.segment_size.unwrap_or(tx.contents.len()).max(1);
            for segment in tx.contents.chunks(size) {
                // Packet loss or a changing route is recovered by the inner QUIC stream.
                let _ = link.send(Bytes::copy_from_slice(segment));
            }
        }
        Poll::Ready(Ok(()))
    }
}

#[derive(Debug)]
pub(super) struct MeshSocket {
    network: NetworkId,
    agent: Weak<Inner>,
    stop: Shutdown,
    transport: Arc<Transport>,
    inbox: mpsc::Sender<(EndpointId, Bytes)>,
    endpoint: OnceCell<Endpoint>,
}

impl MeshSocket {
    pub(super) fn new(
        network: NetworkId,
        local: EndpointId,
        agent: Weak<Inner>,
        stop: Shutdown,
    ) -> Arc<Self> {
        let (inbox, incoming) = mpsc::channel(256);
        Arc::new(Self {
            network,
            agent,
            stop,
            transport: Arc::new(Transport {
                addresses: n0_watcher::Watchable::new(vec![addr(local)]),
                local: addr(local),
                peers: Default::default(),
                incoming: Mutex::new(incoming),
            }),
            inbox,
            endpoint: OnceCell::new(),
        })
    }

    pub(super) fn attach(self: &Arc<Self>, link: Arc<PeerLink>) {
        let peer = link.peer();
        self.transport.peers.rcu(|old| {
            let mut peers = (**old).clone();
            peers.insert(*peer.as_bytes(), link.clone());
            peers
        });
        let this = self.clone();
        tokio::spawn(async move {
            while let Some(bytes) = link.recv().await {
                if this.endpoint.get().is_none() && this.endpoint().await.is_err() {
                    break;
                }
                let _ = this.inbox.try_send((peer, bytes));
            }
            this.transport.peers.rcu(|old| {
                let mut peers = (**old).clone();
                if peers
                    .get(peer.as_bytes())
                    .is_some_and(|p| Arc::ptr_eq(p, &link))
                {
                    peers.remove(peer.as_bytes());
                }
                peers
            });
        });
    }

    async fn endpoint(&self) -> Result<&Endpoint, String> {
        self.endpoint.get_or_try_init(|| async {
            let key = self.agent.upgrade().ok_or("Agent stopped")?.identity.secret_key();
            let endpoint = Endpoint::builder(presets::Minimal)
                .clear_ip_transports().clear_relay_transports()
                .add_custom_transport(Arc::new(Socket(self.transport.clone())))
                .secret_key(key).alpns(vec![crate::ai::ALPN.to_vec()])
                .bind().await.map_err(|e| e.to_string())?;
            let listener = endpoint.clone();
            let stop = self.stop.clone();
            let owner = self.agent.clone();
            let network = self.network;
            tokio::spawn(async move {
                loop {
                    let incoming = tokio::select! {
                        _ = stop.wait() => break,
                        incoming = listener.accept() => match incoming { Some(i) => i, None => break },
                    };
                    let Some(inner) = owner.upgrade() else { break };
                    let Ok(permit) = inner.ai_permits.clone().try_acquire_owned() else { incoming.refuse(); continue };
                    let shutdown = stop.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let serve = async {
                            if let Ok(Ok(conn)) = tokio::time::timeout(ai::CONNECT_TIMEOUT, incoming).await {
                                let _ = ai::serve(&inner, conn, Some(network)).await;
                            }
                        };
                        tokio::select! { _ = shutdown.wait() => {}, _ = serve => {} }
                    });
                }
                listener.close().await;
            });
            Ok(endpoint)
        }).await
    }

    pub(super) fn has_path(&self, peer: EndpointId) -> bool {
        self.transport.peers.load().contains_key(peer.as_bytes())
    }
    pub(super) async fn connect(&self, peer: EndpointId) -> Result<Connection, String> {
        let target = EndpointAddr::from_parts(peer, [TransportAddr::Custom(addr(peer))]);
        self.endpoint()
            .await?
            .connect(target, crate::ai::ALPN)
            .await
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
#[path = "ai_mesh_tests.rs"]
mod tests;
