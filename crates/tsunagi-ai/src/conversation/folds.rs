use super::*;
use std::collections::VecDeque;

/// A presentation change shared only with live devices in the same profile.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct Fold {
    pub chat: ChatRef,
    pub message: String,
    pub block: u32,
    pub open: bool,
}

/// Concurrent clicks on different devices have a deterministic order.
#[derive(Clone, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct FoldEvent {
    pub fold: Fold,
    pub order: (u64, EndpointId),
}

#[derive(Default)]
pub(super) struct Journal {
    clock: u64,
    revision: u64,
    recent: VecDeque<(u64, EndpointId, FoldEvent)>,
}

impl Journal {
    fn insert(&mut self, p: EndpointId, event: FoldEvent) -> bool {
        let f = &event.fold;
        if self.recent.iter().rev().any(|(_, profile, e)| {
            *profile == p
                && e.fold.chat == f.chat
                && e.fold.message == f.message
                && e.fold.block == f.block
                && e.order >= event.order
        }) {
            return false;
        }
        self.clock = self.clock.max(event.order.0);
        self.revision = self.revision.wrapping_add(1);
        if self.recent.len() == tsunagi::config::CHAT_FOLD_EVENTS {
            self.recent.pop_front();
        }
        self.recent.push_back((self.revision, p, event));
        true
    }

    fn read(&self, p: EndpointId, after: Option<u64>) -> (u64, Vec<FoldEvent>) {
        (
            self.revision,
            self.recent
                .iter()
                .filter(|(rev, profile, _)| *profile == p && after.is_some_and(|a| a < *rev))
                .map(|(_, _, e)| e.clone())
                .collect(),
        )
    }
}

impl Fold {
    fn validate(&self) -> Result<(), String> {
        self.chat.object()?;
        parse_id(&self.message)?;
        if self.block as usize > tsunagi::config::AI_OBJECT_BYTES {
            return Err("Invalid code block".into());
        }
        Ok(())
    }
}

pub(crate) fn receive(s: &Service, p: EndpointId, event: FoldEvent) -> Result<(), String> {
    event.fold.validate()?;
    if event.order.0 == u64::MAX {
        return Err("Invalid fold sequence".into());
    }
    s.conversations
        .folds
        .send_if_modified(|log| log.insert(p, event));
    Ok(())
}

pub(super) async fn publish(s: &Service, p: EndpointId, fold: Fold) -> Result<(), String> {
    fold.validate()?;
    let mut event = None;
    s.conversations.folds.send_modify(|log| {
        let e = FoldEvent {
            fold,
            order: (log.clock.saturating_add(1), s.agent.endpoint_id()),
        };
        log.insert(p, e.clone());
        event = Some(e);
    });
    if let Some(event) = event {
        let peers = s.agent.live_ai_devices(p).await;
        let mut sends = tokio::task::JoinSet::new();
        let data = serde_json::to_string(&crate::owner::Request::Fold(event))
            .map_err(|_| "Invalid fold event")?;
        for peer in peers {
            let agent = s.agent.clone();
            let data = data.clone();
            sends.spawn(async move {
                let _ = agent.profile_ai_call(p, peer, data).await;
            });
        }
        // A stopped client or an old peer must not hold up the next chat command.
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            while sends.join_next().await.is_some() {}
        })
        .await;
    }
    Ok(())
}

pub(super) async fn watch(
    s: &Service,
    p: EndpointId,
    since: [u64; 2],
    after: Option<u64>,
) -> Result<Value, String> {
    let mut inbox = s.conversations.changes.subscribe();
    let mut folds = s.conversations.folds.subscribe();
    if *inbox.borrow_and_update() == since && after == Some(folds.borrow_and_update().revision) {
        tokio::select! {
            _ = inbox.changed() => {},
            _ = folds.changed() => {},
            _ = tokio::time::sleep(Duration::from_secs(3)) => {},
        }
    }
    if s.active_profile().await? != p {
        return Err("Active profile changed".into());
    }
    let (cursor, events) = folds.borrow().read(p, after);
    Ok(json!((*inbox.borrow(), cursor, events)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn new_views_skip_history_and_late_duplicate_events_cannot_reopen_a_block() {
        let p = tsunagi::DeviceIdentity::generate().endpoint_id();
        let other = tsunagi::DeviceIdentity::generate().endpoint_id();
        let event = FoldEvent {
            order: (2, p),
            fold: Fold {
                chat: ChatRef {
                    home: p,
                    id: "ab".repeat(16),
                },
                message: "cd".repeat(16),
                block: 2,
                open: false,
            },
        };
        let mut log = Journal::default();
        assert!(log.insert(p, event.clone()));
        assert!(!log.insert(
            p,
            FoldEvent {
                order: (1, p),
                ..event
            }
        ));
        assert!(log.read(p, None).1.is_empty() && log.read(other, Some(0)).1.is_empty());
        let (cursor, events) = log.read(p, Some(0));
        assert_eq!(events.len(), 1);
        assert!(log.read(p, Some(cursor)).1.is_empty());
    }
}
