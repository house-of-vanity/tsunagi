//! Disposable catalog observations. Only the serving agent advertises availability.
use crate::{Service, management::Scope, registry::parse_id};
use futures_util::{StreamExt, stream};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tsunagi::{ai::AiReply, iroh_types::EndpointId};

type Key = (EndpointId, EndpointId, [u8; 16]);
type Catalog = Vec<(String, String)>;
const PERIOD: Duration = Duration::from_secs(8);
#[derive(Default)]
pub(crate) struct Monitor {
    observations: Mutex<BTreeMap<Key, (Instant, Catalog)>>,
    wake: Arc<tokio::sync::Notify>,
}
impl Monitor {
    pub(crate) fn models(&self, p: EndpointId, peer: &str, id: &str) -> Option<Catalog> {
        self.observations
            .lock()
            .ok()?
            .get(&(p, peer.parse().ok()?, parse_id(id).ok()?))
            .map(|(_, m)| m.clone())
    }
    pub(crate) fn published(&self, p: EndpointId, peer: EndpointId, id: [u8; 16]) -> bool {
        self.observations.lock().ok().is_some_and(|m| {
            m.get(&(p, peer, id))
                .is_some_and(|(_, models)| !models.is_empty())
        })
    }
    pub(crate) fn invalidate(&self, p: EndpointId, peer: EndpointId, id: [u8; 16]) {
        self.observations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&(p, peer, id));
        self.wake.notify_one();
    }
    pub(crate) fn wake(&self) {
        self.wake.notify_one();
    }
    pub(crate) fn catalog(&self, p: EndpointId, peer: EndpointId, id: [u8; 16]) -> Option<AiReply> {
        let map = self.observations.lock().ok()?;
        let (at, models) = map.get(&(p, peer, id))?;
        if at.elapsed() > PERIOD * 3 {
            return None;
        }
        Some(crate::provider::one(
            json!({"data":models.iter().map(|(id,kind)|json!({"id":id,"kind":kind})).collect::<Vec<_>>()}),
        ))
    }
}
pub(crate) fn start(service: &Arc<Service>) {
    let weak = Arc::downgrade(service);
    let wake = service.availability.wake.clone();
    tokio::spawn(async move {
        loop {
            let Some(s) = weak.upgrade() else { break };
            if s.agent.plugins().airs
                && let Ok(p) = s.active_profile().await
            {
                refresh(&s, p).await;
            }
            drop(s);
            tokio::select! { _=wake.notified()=>{}, _=tokio::time::sleep(PERIOD)=>{} }
        }
    });
}
async fn refresh(s: &Service, p: EndpointId) {
    let scope = Scope {
        profile: p,
        network: None,
    };
    let Ok(inventory) = s.inventory(scope).await else {
        return;
    };
    let visible: BTreeSet<_> = inventory
        .mine
        .iter()
        .chain(&inventory.rows)
        .filter(|r| r.online)
        .filter_map(|r| Some((p, r.peer.parse().ok()?, parse_id(&r.id).ok()?)))
        .collect();
    let pending = {
        let mut map = s
            .availability
            .observations
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.retain(|key, _| visible.contains(key));
        visible
            .into_iter()
            .filter(|key| map.get(key).is_none_or(|(t, _)| t.elapsed() >= PERIOD))
            .collect::<Vec<_>>()
    };
    let mut replies = stream::iter(pending)
        .map(|key| async move {
            let models =
                tokio::time::timeout(Duration::from_secs(9), s.models(scope, key.1, key.2, true))
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or_default();
            let mut catalog: Catalog = models.into_iter().map(|m| (m.id, m.kind)).collect();
            catalog.sort_unstable();
            catalog.dedup();
            (key, catalog)
        })
        .buffer_unordered(8);
    while let Some((key, catalog)) = replies.next().await {
        let online = !catalog.is_empty();
        let old = s
            .availability
            .observations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, (Instant::now(), catalog.clone()));
        if old.as_ref().is_none_or(|(_, m)| m != &catalog) {
            s.conversations.notify(1);
            if key.1 == s.agent.endpoint_id() && old.is_some_and(|(_, m)| !m.is_empty()) != online {
                s.announce_all().await;
            }
        }
    }
}
