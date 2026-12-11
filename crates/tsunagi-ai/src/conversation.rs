//! Native conversation views over the same signed profile records used by other clients.
use crate::{Service, management::Scope, registry::parse_id};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{Mutex, watch};
use tsunagi::{
    Event,
    ai::{ObjectId, ObjectKind},
    config::CHAT_PAGE_SIZE,
    iroh_types::EndpointId,
};
pub(crate) mod folds;
mod outbox;
pub use folds::{Fold, FoldEvent};
#[cfg(test)]
mod tests;
mod tools;
mod turn;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct ChatRef {
    pub home: EndpointId,
    pub id: String,
}
impl ChatRef {
    fn object(&self) -> Result<ObjectId, String> {
        Ok(ObjectId {
            kind: ObjectKind::Chat,
            home: self.home,
            id: parse_id(&self.id)?,
        })
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct Submission {
    pub chat: ChatRef,
    pub message: String,
    pub text: String,
    pub model: String,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub network: Option<tsunagi::NetworkId>,
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum Request {
    Inbox,
    Catalog,
    Models {
        peer: EndpointId,
        endpoint: String,
    },
    Watch {
        since: [u64; 2],
    },
    WatchScreen {
        since: [u64; 2],
        after: Option<u64>,
    },
    SetFold {
        fold: Fold,
    },
    Page {
        chat: ChatRef,
        end: Option<usize>,
    },
    Send(Submission),
    Rename {
        chat: ChatRef,
        expected: u64,
        title: String,
    },
    Delete {
        chat: ChatRef,
        expected: u64,
    },
    Stop {
        chat: ChatRef,
        token: String,
    },
    Dismiss {
        message: String,
    },
}
#[derive(Clone, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct Summary {
    pub chat: ChatRef,
    pub title: String,
    pub version: u64,
    pub updated: u64,
    pub pending: bool,
}
#[derive(Clone, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct Message {
    pub id: String,
    pub role: String,
    pub content: String,
    pub provider: String,
    pub model: String,
    pub error: Option<String>,
    pub pending: bool,
    #[serde(default)]
    pub notice: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stats: Option<TurnStats>,
}

/// Measurements for one provider attempt. Token counts are supplied by the backend.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[allow(missing_docs)]
pub struct TurnStats {
    pub elapsed_ms: u64,
    pub first_text_ms: Option<u64>,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub characters: u64,
}
/// Public activity reported by the Codex worker for the current turn.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodexActivity {
    /// The provider has accepted the turn.
    Working,
    /// The provider has started a reasoning item.
    Thinking,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct Page {
    pub version: u64,
    pub total: usize,
    pub start: usize,
    pub messages: Vec<Message>,
    pub busy: bool,
    #[serde(default)]
    pub drawing: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codex_activity: Option<CodexActivity>,
    #[serde(default)]
    pub waiting: bool,
    pub token: Option<String>,
    pub model: String,
    #[serde(default)]
    pub network: Option<tsunagi::NetworkId>,
}
#[derive(Clone, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct Choice {
    pub peer: EndpointId,
    pub id: String,
    pub label: String,
    pub host: String,
    pub provider: String,
    pub online: bool,
    #[serde(default)]
    pub network: Option<tsunagi::NetworkId>,
    #[serde(default)]
    pub models: Vec<String>,
}
/// Select the requested route when possible, then a matching model and provider.
/// Shared replacements stay in the network the user selected. A caller may
/// temporarily exclude failed routes without altering the durable preference.
pub fn next_model<'a>(
    catalog: &'a [Choice],
    selected: &str,
    provider: &str,
    network: Option<tsunagi::NetworkId>,
    available: impl Fn(&str) -> bool,
) -> Option<(String, &'a Choice, &'a str)> {
    let (_, _, wanted) = turn::route(selected).ok()?;
    catalog
        .iter()
        .filter(|c| c.online)
        .flat_map(|c| {
            c.models
                .iter()
                .map(move |name| (format!("{}/{}/{name}", c.peer, c.id), c, name.as_str()))
        })
        .filter(|(key, c, _)| {
            (key == selected || c.network.is_none() || c.network == network) && available(key)
        })
        .min_by(|(a, ac, an), (b, bc, bn)| {
            let priority = |k: &str, c: &Choice, n: &str| {
                (
                    k != selected,
                    n != wanted,
                    c.provider != provider,
                    c.network.is_some(),
                )
            };
            priority(a, ac, an)
                .cmp(&priority(b, bc, bn))
                .then_with(|| a.cmp(b))
        })
}
type Cached = BTreeMap<ObjectId, (u64, Option<Summary>)>;
pub(crate) struct Runtime {
    folds: watch::Sender<folds::Journal>,
    wake: Arc<tokio::sync::Notify>,
    changes: watch::Sender<[u64; 2]>,
    summaries: Mutex<(Option<EndpointId>, Cached)>,
    // First observation of a competing run, for monotonic lease expiry.
    observed: std::sync::Mutex<BTreeMap<(EndpointId, ObjectId), (u64, Instant)>>,
}
impl Runtime {
    pub(crate) fn new() -> Self {
        Self {
            folds: watch::channel(folds::Journal::default()).0,
            wake: Default::default(),
            changes: watch::channel(rand::random()).0,
            summaries: Default::default(),
            observed: Default::default(),
        }
    }
    pub(crate) fn notify(&self, index: usize) {
        self.changes
            .send_modify(|g| g[index] = g[index].wrapping_add(1));
    }
}
pub(crate) fn start(service: &Arc<Service>) {
    let weak = Arc::downgrade(service);
    let mut events = service.agent.subscribe();
    tokio::spawn(async move {
        loop {
            let event = events.recv().await;
            let Some(s) = weak.upgrade() else { break };
            match event {
                Ok(Event::AiObjectChanged {
                    kind: ObjectKind::Chat,
                }) => s.conversations.notify(0),
                Ok(
                    Event::AiCatalogChanged
                    | Event::AiObjectChanged {
                        kind: ObjectKind::Endpoint,
                    }
                    | Event::PeerConnected { .. }
                    | Event::PeerDisconnected { .. }
                    | Event::NetworkActivated { .. }
                    | Event::NetworkDeactivated { .. },
                ) => {
                    s.conversations.notify(1);
                    s.availability.wake();
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    s.conversations.notify(0);
                    s.conversations.notify(1);
                }
                Err(_) => break,
                _ => {}
            }
        }
    });
    outbox::start(service);
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn empty(title: &str) -> Value {
    json!({"conversation":{"title":title,"models":[],"history":{"messages":{},"currentId":null}},"run":null,"route":{}})
}
fn chain(doc: &Value) -> Result<Vec<&Value>, String> {
    let history = &doc["conversation"]["history"];
    let messages = history["messages"]
        .as_object()
        .ok_or("Conversation history is unreadable")?;
    let mut id = history["currentId"].as_str();
    let mut result = Vec::new();
    let mut seen = BTreeSet::new();
    while let Some(key) = id {
        if !seen.insert(key) {
            return Err("Conversation contains a parent cycle".into());
        }
        let m = messages
            .get(key)
            .ok_or("Conversation references a missing message")?;
        if !m.is_object() || (!m["parentId"].is_null() && !m["parentId"].is_string()) {
            return Err("Invalid conversation message".into());
        }
        result.push(m);
        id = m["parentId"].as_str();
    }
    result.reverse();
    Ok(result)
}
fn project(
    doc: &Value,
    version: u64,
    end: Option<usize>,
    pending: Vec<Message>,
) -> Result<Page, String> {
    let path = chain(doc)?;
    let total = path.len() + pending.len();
    let end = end.unwrap_or(total).min(total);
    let start = end.saturating_sub(CHAT_PAGE_SIZE);
    let messages = path[start.min(path.len())..end.min(path.len())]
        .iter()
        .map(|m| {
            let text = |k: &str| m[k].as_str().unwrap_or_default().to_owned();
            Message {
                id: text("id"),
                role: text("role"),
                content: text("content"),
                model: text("model"),
                provider: text("provider"),
                error: m["error"]["content"].as_str().map(str::to_owned),
                // Older agents persisted this generated label in Russian.
                // Translate only its known prefix when projecting the view;
                // signed history, model names and conversation text stay intact.
                notice: m["routeNotice"].as_str().map(|notice| {
                    notice.strip_prefix("Модель заменена · ").map_or_else(
                        || notice.to_owned(),
                        |route| format!("Model changed · {route}"),
                    )
                }),
                stats: TurnStats::deserialize(&m["stats"]).ok(),
                pending: false,
            }
        })
        .chain(
            pending
                .into_iter()
                .skip(start.saturating_sub(path.len()))
                .take(end.saturating_sub(start.max(path.len()))),
        )
        .collect();
    Ok(Page {
        version,
        total,
        start,
        messages,
        network: serde_json::from_value(doc["route"]["network"].clone()).unwrap_or_default(),
        busy: doc["run"].is_object(),
        waiting: doc["run"]["waiting"].as_bool().unwrap_or(false),
        drawing: doc["run"]["drawing"].as_bool().unwrap_or(false),
        codex_activity: CodexActivity::deserialize(&doc["run"]["codexActivity"]).ok(),
        token: doc["run"]["token"].as_str().map(str::to_owned),
        model: doc["route"]["selected"]
            .as_str()
            .or_else(|| doc["conversation"]["models"][0].as_str())
            .unwrap_or_default()
            .into(),
    })
}
async fn load(
    s: &Service,
    p: EndpointId,
    id: ObjectId,
) -> Result<Option<(u64, Option<Value>)>, String> {
    let Some(row) = s.agent.ai_object(p, id).await.map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    let doc = row
        .content
        .as_deref()
        .map(serde_json::from_str)
        .transpose()
        .map_err(|_| "Invalid stored chat")?;
    Ok(Some((row.version, doc)))
}
async fn save(
    s: &Service,
    p: EndpointId,
    id: ObjectId,
    version: u64,
    doc: Option<&Value>,
) -> Result<u64, String> {
    s.agent
        .write_ai_object(p, id, version, doc.map(Value::to_string))
        .await
        .map(|row| row.version)
        .map_err(|e| e.to_string())
}
async fn inbox(s: &Service, p: EndpointId) -> Result<Vec<Summary>, String> {
    let mut cache = s.conversations.summaries.lock().await;
    if cache.0 != Some(p) {
        *cache = (Some(p), BTreeMap::new());
    }
    let index = s
        .agent
        .ai_object_index(p)
        .await
        .map_err(|e| e.to_string())?;
    for (id, v) in index
        .into_iter()
        .filter(|(id, _)| id.kind == ObjectKind::Chat)
    {
        if cache.1.get(&id).is_some_and(|(old, _)| *old == v) {
            continue;
        }
        if let Some((version, doc)) = load(s, p, id).await? {
            let summary = doc.map(|d| {
                let c = &d["conversation"];
                let h = &c["history"];
                let last = h["currentId"].as_str().unwrap_or_default();
                Summary {
                    chat: ChatRef {
                        home: id.home,
                        id: hex::encode(id.id),
                    },
                    title: c["title"]
                        .as_str()
                        .unwrap_or("Chat")
                        .chars()
                        .take(100)
                        .collect(),
                    version,
                    updated: h["messages"][last]["timestamp"].as_u64().unwrap_or(0),
                    pending: false,
                }
            });
            cache.1.insert(id, (version, summary));
        }
    }
    let mut rows: BTreeMap<_, _> = cache
        .1
        .values()
        .filter_map(|(_, m)| m.clone())
        .map(|r| (r.chat.clone(), r))
        .collect();
    drop(cache);
    for (turn, _) in outbox::list(s, p).await? {
        rows.entry(turn.chat.clone())
            .or_insert_with(|| Summary {
                chat: turn.chat,
                title: turn.text.chars().take(80).collect(),
                version: 0,
                updated: now(),
                pending: true,
            })
            .pending = true;
    }
    let mut rows: Vec<_> = rows.into_values().collect();
    rows.sort_by_key(|r| std::cmp::Reverse(r.updated));
    Ok(rows)
}
async fn choices(s: &Service, scope: Scope) -> Result<Vec<Choice>, String> {
    let view = s.snapshot(scope).await?;
    let mut rows = BTreeMap::new();
    for (r, own) in view
        .rows
        .into_iter()
        .map(|r| (r, false))
        .chain(view.mine.into_iter().map(|r| (r, true)))
    {
        let peer = r.peer.parse().map_err(|_| "Invalid serving device")?;
        let key = (peer, r.id.clone());
        if !r.online {
            rows.remove(&key);
            continue;
        }
        let Some(models) = s.availability.models(scope.profile, &r.peer, &r.id) else {
            continue;
        };
        let models: Vec<_> = models
            .into_iter()
            .filter(|(_, kind)| kind == "llm")
            .map(|(id, _)| id)
            .collect();
        if models.is_empty() {
            continue;
        }
        let provider = r.provider(own).into();
        let network = if own {
            None
        } else {
            r.publications.first().and_then(|n| n.parse().ok())
        };
        rows.insert(
            key,
            Choice {
                peer,
                id: r.id,
                label: r.name,
                host: r.peer_name,
                online: true,
                provider,
                models,
                network,
            },
        );
    }
    Ok(rows.into_values().collect())
}
pub(super) async fn handle(s: &Arc<Service>, p: EndpointId, cmd: Request) -> Result<Value, String> {
    let scope = Scope {
        profile: p,
        network: None,
    };
    match cmd {
        Request::WatchScreen { since, after } => folds::watch(s, p, since, after).await,
        Request::SetFold { fold } => {
            folds::publish(s, p, fold).await?;
            Ok(Value::Null)
        }
        Request::Watch { since } => {
            let mut rx = s.conversations.changes.subscribe();
            if *rx.borrow_and_update() == since {
                let _ = tokio::time::timeout(Duration::from_secs(3), rx.changed()).await;
            }
            if s.active_profile().await? != p {
                return Err("Active profile changed".into());
            }
            Ok(json!(*rx.borrow()))
        }
        Request::Catalog => Ok(json!(choices(s, scope).await?)),
        Request::Models { peer, endpoint } => {
            s.snapshot(scope).await?;
            Ok(json!(
                s.models(scope, peer, parse_id(&endpoint)?, true)
                    .await?
                    .into_iter()
                    .filter(|m| m.kind == "llm")
                    .map(|m| m.id)
                    .collect::<Vec<_>>()
            ))
        }
        Request::Inbox => Ok(json!(inbox(s, p).await?)),
        Request::Page { chat, end } => {
            let (version, doc) = load(s, p, chat.object()?).await?.unwrap_or((0, None));
            let doc = doc.unwrap_or_else(|| empty(""));
            let pending = outbox::list(s, p)
                .await?
                .into_iter()
                .filter(|(turn, _)| {
                    turn.chat == chat
                        && doc["conversation"]["history"]["messages"]
                            .get(&turn.message)
                            .is_none()
                })
                .map(|(turn, error)| Message {
                    id: turn.message,
                    role: "user".into(),
                    content: turn.text,
                    model: turn.model,
                    provider: turn.provider,
                    error,
                    pending: true,
                    notice: None,
                    stats: None,
                })
                .collect();
            Ok(json!(project(&doc, version, end, pending)?))
        }
        Request::Send(sub) => {
            outbox::enqueue(s, p, sub).await?;
            Ok(Value::Null)
        }
        Request::Dismiss { message } => {
            outbox::dismiss(s, p, message).await?;
            Ok(Value::Null)
        }
        Request::Delete { chat, expected } => {
            save(s, p, chat.object()?, expected, None).await?;
            Ok(Value::Null)
        }
        Request::Rename { ref chat, .. } | Request::Stop { ref chat, .. } => {
            let id = chat.object()?;
            let (version, Some(mut doc)) = load(s, p, id).await?.ok_or("Unknown chat")? else {
                return Err("Deleted chat".into());
            };
            chain(&doc)?;
            if let Request::Rename {
                title, expected, ..
            } = cmd
            {
                if expected != version {
                    return Err("Chat changed; try again".into());
                }
                if title.trim().is_empty() || title.chars().count() > 100 {
                    return Err("Use a title of 1–100 characters".into());
                }
                if !doc["run"].is_null() {
                    return Err("Wait for the current response".into());
                }
                doc["conversation"]["title"] = json!(title.trim());
            } else if let Request::Stop { token, .. } = cmd {
                if doc["run"]["token"].as_str() != Some(&token) {
                    return Err("Response has already ended".into());
                }
                let mid = doc["conversation"]["history"]["currentId"]
                    .as_str()
                    .ok_or("No active reply")?
                    .to_owned();
                doc["conversation"]["history"]["messages"][&mid]["done"] = json!(true);
                doc["run"] = Value::Null;
            }
            save(s, p, id, version, Some(&doc)).await?;
            Ok(Value::Null)
        }
    }
}
