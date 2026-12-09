//! Network admission and cancellation on a real, independent AI connection.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};
use tsunagi::{
    NetworkId,
    ai::{AiCall, AiHost, AiReply, EndpointBadge, PublishedEndpoint},
    discovery::SharedMemoryDiscovery,
    testing::{TestAgent, network, wait_for_peers},
};

#[derive(Debug, Default)]
struct Publisher {
    network: Mutex<Option<NetworkId>>,
    cancelled: Arc<tokio::sync::Notify>,
}

impl AiHost for Publisher {
    fn published(&self, network: NetworkId) -> Vec<PublishedEndpoint> {
        if *self.network.lock().unwrap() == Some(network) {
            vec![PublishedEndpoint {
                id: [7; 16],
                name: "Example".into(),
                badge: EndpointBadge::Remote,
            }]
        } else {
            vec![]
        }
    }

    fn call(&self, _: NetworkId, _: AiCall) -> tsunagi::ai::ReplyFuture<'_> {
        Box::pin(async {
            let (body, rx) = tokio::sync::mpsc::channel(1);
            body.send(Ok(bytes::Bytes::from_static(b"first")))
                .await
                .unwrap();
            let cancelled = self.cancelled.clone();
            tokio::spawn(async move {
                body.closed().await;
                cancelled.notify_one();
            });
            Ok(AiReply {
                status: 200,
                content_type: "text/event-stream".into(),
                body: rx,
            })
        })
    }
}

#[tokio::test]
async fn first_chunk_precedes_completion_and_withdrawal_and_network_scope_are_enforced() {
    let d = SharedMemoryDiscovery::new();
    let a = TestAgent::spawn(&d).await.unwrap();
    let b = TestAgent::spawn(&d).await.unwrap();
    let host = Arc::new(Publisher::default());
    b.agent.set_ai_host(host.clone()).unwrap();
    let (name, secret) = network("ai-published");
    let n = a.agent.join_network(&name, &secret).await.unwrap();
    b.agent.join_network(&name, &secret).await.unwrap();
    let (name, secret) = network("ai-private");
    let other = a.agent.join_network(&name, &secret).await.unwrap();
    b.agent.join_network(&name, &secret).await.unwrap();
    wait_for_peers(&a.agent, n, 1).await;
    wait_for_peers(&a.agent, other, 1).await;
    *host.network.lock().unwrap() = Some(n);
    b.agent.reannounce(n).await.unwrap();
    let call = AiCall::Models { endpoint: [7; 16] };
    let mut reply = a
        .agent
        .ai_call(n, b.agent.endpoint_id(), call.clone())
        .await
        .unwrap();
    assert_eq!(reply.body.recv().await.unwrap().unwrap(), &b"first"[..]);
    drop(reply);
    tokio::time::timeout(std::time::Duration::from_secs(5), host.cancelled.notified())
        .await
        .expect("dropping the consumer must release the publisher stream");
    assert!(
        a.agent
            .ai_call(other, b.agent.endpoint_id(), call.clone())
            .await
            .is_err()
    );
    *host.network.lock().unwrap() = None;
    assert!(
        a.agent
            .ai_call(n, b.agent.endpoint_id(), call)
            .await
            .is_err()
    );
    a.agent.shutdown().await;
    b.agent.shutdown().await;
}
