#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;
use crate::{
    BoxFuture,
    ai::{AiCall, AiHost, AiReply, EndpointBadge, PublishedEndpoint, ReplyFuture},
    dataplane::{relay::RelayHub, transport::TransportError},
    discovery::SharedMemoryDiscovery,
    testing::{TestAgent, network, wait_for_peers},
};
use std::{
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};
use tokio::time::{Instant, sleep_until};

// Schedule the datagrams in the link itself. This exercises the real QUIC
// retransmissions, membership handshake and framing with deterministic loss.
type Delivery = (Instant, Bytes);
#[derive(Debug)]
struct DelayedLink {
    network: NetworkId,
    peer: EndpointId,
    tx: mpsc::Sender<Delivery>,
    rx: tokio::sync::Mutex<mpsc::Receiver<Delivery>>,
    sent: AtomicUsize,
}
impl PacketLink for DelayedLink {
    fn network(&self) -> NetworkId {
        self.network
    }
    fn peer(&self) -> EndpointId {
        self.peer
    }
    fn max_datagram_size(&self) -> usize {
        crate::config::MAX_DATA_DATAGRAM
    }
    fn send(&self, bytes: Bytes) -> Result<(), TransportError> {
        let sequence = self.sent.fetch_add(1, Ordering::Relaxed) + 1;
        if !sequence.is_multiple_of(17) {
            let _ = self
                .tx
                .try_send((Instant::now() + Duration::from_millis(250), bytes));
        }
        Ok(())
    }
    fn recv(&self) -> BoxFuture<'_, Option<Bytes>> {
        Box::pin(async {
            let (time, bytes) = self.rx.lock().await.recv().await?;
            sleep_until(time).await;
            Some(bytes)
        })
    }
    fn closed(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.tx.closed())
    }
    fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }
    fn path_description(&self) -> String {
        "delayed test link".into()
    }
}

#[derive(Debug, Default)]
struct Publisher(AtomicUsize);
impl AiHost for Publisher {
    fn published(&self, _: NetworkId) -> Vec<PublishedEndpoint> {
        vec![PublishedEndpoint {
            id: [9; 16],
            name: "Slow path".into(),
            badge: EndpointBadge::Remote,
        }]
    }
    fn call(&self, _: NetworkId, _: AiCall) -> ReplyFuture<'_> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Box::pin(async {
            let (tx, body) = mpsc::channel(1);
            tx.try_send(Ok(Bytes::from(vec![4; 96 * 1024]))).unwrap();
            Ok(AiReply {
                status: 200,
                content_type: "application/json".into(),
                body,
            })
        })
    }
}

#[tokio::test]
async fn half_second_rtt_and_packet_loss_preserve_the_answer_and_start_one_generation() {
    let d = SharedMemoryDiscovery::new();
    let a = TestAgent::spawn(&d).await.unwrap();
    let b = TestAgent::spawn(&d).await.unwrap();
    let (name, secret) = network("slow-ai");
    let n = a.agent.join_network(&name, &secret).await.unwrap();
    b.agent.join_network(&name, &secret).await.unwrap();
    let publisher = Arc::new(Publisher::default());
    b.agent.set_ai_host(publisher.clone()).unwrap();
    wait_for_peers(&a.agent, n, 1).await;
    let (ab, to_b) = mpsc::channel(256);
    let (ba, to_a) = mpsc::channel(256);
    let mut hubs = Vec::new();
    let mut links = Vec::new();
    for (local, peer, tx, rx) in [(&a, &b, ab, to_a), (&b, &a, ba, to_b)] {
        let peer = peer.agent.endpoint_id();
        let hub = RelayHub::new(n, local.agent.endpoint_id());
        let raw = Arc::new(DelayedLink {
            network: n,
            peer,
            tx,
            rx: rx.into(),
            sent: Default::default(),
        });
        hub.set_direct(peer, "slow-link", raw.clone());
        let virtual_link = hub.link(peer, PROTOCOL);
        local.agent.inner.networks.read().await[&n]
            .ai_mesh
            .attach(virtual_link);
        links.push(raw);
        hubs.push(hub);
    }
    tokio::time::timeout(crate::testing::DEADLINE, async {
        let mut reply = a
            .agent
            .ai_call(
                n,
                b.agent.endpoint_id(),
                AiCall::Chat {
                    endpoint: [9; 16],
                    json: b"{}".to_vec(),
                },
            )
            .await
            .unwrap();
        let mut answer = Vec::new();
        while let Some(chunk) = reply.body.recv().await {
            answer.extend(chunk.unwrap());
        }
        assert_eq!(answer, vec![4; 96 * 1024]);
    })
    .await
    .unwrap();
    assert!(
        links[1].sent.load(Ordering::Relaxed) > 17,
        "response must traverse the impaired carrier"
    );
    assert_eq!(publisher.0.load(Ordering::Relaxed), 1);
    for hub in hubs {
        hub.close();
    }
    a.agent.shutdown().await;
    b.agent.shutdown().await;
}
