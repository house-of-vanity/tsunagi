use serde::de::DeserializeOwned;
use serde_json::Value;
use std::time::Duration;
use tokio::sync::mpsc;
use tsunagi::identity::ProfileInfo;
use tsunagi::iroh_types::EndpointId;
use tsunagi_ai::conversation::{ChatRef, Choice, Page, Request, Summary};

pub(super) enum Update {
    Folds(Vec<tsunagi_ai::conversation::FoldEvent>),
    Connected(EndpointId, EndpointId, String),
    Profiles(Vec<ProfileInfo>),
    Switched(Result<(), String>),
    Offline(String),
    Inbox(Vec<Summary>),
    Catalog(Vec<Choice>),
    Page(ChatRef, Option<usize>, Page),
    Sent(String, Result<(), String>),
    Error(String),
}
struct Session {
    http: reqwest::Client,
    url: String,
    key: String,
    profile: EndpointId,
    device: EndpointId,
    name: String,
    profiles: Vec<ProfileInfo>,
}
impl Session {
    async fn connect(host: &impl super::Host) -> Result<Self, String> {
        let (profiles, view) = host.connect().await?;
        let p = profiles.active;
        if view.profile != p.to_string() {
            return Err("Profile changed".into());
        }
        let http = tsunagi_ai::http_client()?
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|_| "Cannot start local chat client")?;
        Ok(Self {
            http,
            url: format!("{}/native", view.gateway),
            key: view.workspace_key.ok_or("Gateway key unavailable")?,
            profile: p,
            device: view.device.parse().map_err(|_| "Invalid device")?,
            name: profiles
                .entries
                .iter()
                .find(|r| r.id == p)
                .map(|r| r.name.clone())
                .unwrap_or_default(),
            profiles: profiles.entries,
        })
    }
    async fn request(&self, cmd: &Request) -> Result<reqwest::Response, String> {
        self.http
            .post(&self.url)
            .bearer_auth(&self.key)
            .json(cmd)
            .send()
            .await
            .map_err(|e| {
                if e.is_timeout() {
                    "The agent took too long to respond"
                } else {
                    "Could not connect to the local agent"
                }
                .into()
            })
    }
    async fn api<T: DeserializeOwned>(&self, cmd: &Request) -> Result<T, String> {
        Self::decode(self.request(cmd).await?).await
    }
    async fn decode<T: DeserializeOwned>(response: reqwest::Response) -> Result<T, String> {
        if !response.status().is_success() {
            let status = response.status();
            let v: Value = response.json().await.unwrap_or_default();
            return Err(format!(
                "{} · HTTP {}",
                v["error"]["message"]
                    .as_str()
                    .unwrap_or(match status.as_u16() {
                        404 =>
                            "This agent does not support the Airs request. Check the running agent's version",
                        401 | 403 => "Access to the active profile's chat was denied",
                        409 => "The chat has changed",
                        _ => "The agent rejected the Airs request",
                    }),
                status.as_u16()
            ));
        }
        response
            .json()
            .await
            .map_err(|_| "Invalid response from the agent".into())
    }

    async fn watch(
        &self,
        since: [u64; 2],
        after: Option<u64>,
        legacy: &mut bool,
    ) -> Result<([u64; 2], u64, Vec<tsunagi_ai::conversation::FoldEvent>), String> {
        if !*legacy {
            let response = self.request(&Request::WatchScreen { since, after }).await?;
            // Older native agents reject an unknown tagged request while decoding its body.
            if response.status() != reqwest::StatusCode::UNPROCESSABLE_ENTITY {
                return Self::decode(response).await;
            }
            *legacy = true;
        }
        Ok((self.api(&Request::Watch { since }).await?, 0, Vec::new()))
    }
}
#[derive(Clone)]
struct Sink {
    tx: mpsc::Sender<Update>,
    ctx: egui::Context,
}
impl Sink {
    async fn put(&self, u: Update) {
        if self.tx.send(u).await.is_ok() {
            self.ctx.request_repaint();
        }
    }
}
pub(super) struct Client {
    pub tx: mpsc::Sender<(EndpointId, Request)>,
    pub rx: mpsc::Receiver<Update>,
    pub switch: mpsc::Sender<tsunagi::identity::ProfileAction>,
}
impl Client {
    pub fn spawn(
        handle: &tokio::runtime::Handle,
        ctx: &egui::Context,
        host: impl super::Host,
    ) -> Self {
        let (tx, mut commands) = mpsc::channel(24);
        let (events, rx) = mpsc::channel(32);
        let (switch, mut switches) = mpsc::channel(1);
        let sink = Sink {
            tx: events,
            ctx: ctx.clone(),
        };
        handle.spawn(async move {
            while !sink.tx.is_closed() {
                let session = async {
                    let s = Session::connect(&host).await?;
                    sink.put(Update::Connected(s.profile, s.device, s.name.clone()))
                        .await;
                    sink.put(Update::Profiles(s.profiles.clone())).await;
                    let labels = follow_profiles(&host, s.profile, s.profiles.clone(), &sink);
                    tokio::select! {
                        result = follow(s, &sink, &mut commands) => result,
                        result = labels => result,
                    }
                };
                tokio::select! {
                    biased;
                    next = switches.recv() => {
                        let Some(id) = next else {break};
                        let result = match id {
                            tsunagi::identity::ProfileAction::Select(id)=>host.switch(id).await,
                            tsunagi::identity::ProfileAction::Rename(id,name)=>host.rename(id,name).await,
                            tsunagi::identity::ProfileAction::Delete(id)=>host.delete(id).await,
                            _=>Err("Unsupported profile action".into()),
                        };
                        sink.put(Update::Switched(result)).await;
                    }
                    result = session => {
                        if let Err(e) = result {
                            sink.put(Update::Offline(e)).await;
                            tokio::time::sleep(Duration::from_millis(650)).await;
                        }
                    }
                }
            }
        });
        Self { tx, rx, switch }
    }
}
// Label refresh runs alongside the long poll, without cancelling chat watches.
async fn follow_profiles(
    host: &impl super::Host,
    active: EndpointId,
    mut entries: Vec<ProfileInfo>,
    sink: &Sink,
) -> Result<(), String> {
    let mut tick = tokio::time::interval(Duration::from_secs(3));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    tick.reset();
    loop {
        tick.tick().await;
        let profiles = host.profiles().await?;
        if profiles.active != active || sink.tx.is_closed() {
            return Ok(());
        }
        if profiles.entries != entries {
            entries = profiles.entries;
            sink.put(Update::Profiles(entries.clone())).await;
        }
    }
}
async fn follow(
    s: Session,
    sink: &Sink,
    commands: &mut mpsc::Receiver<(EndpointId, Request)>,
) -> Result<(), String> {
    let mut stamp = [0; 2];
    let mut after = None;
    let mut legacy = false;
    let mut last_catalog = std::time::Instant::now();
    loop {
        tokio::select! {
            biased;
            cmd = commands.recv() => {
                let Some((profile, cmd)) = cmd else { return Ok(()) };
                if profile != s.profile || (legacy && matches!(cmd, Request::SetFold { .. })) {
                    continue;
                }
                let result = match &cmd {
                    Request::Page { chat, end } => s.api(&cmd).await.map(|page| Update::Page(chat.clone(), *end, page)),
                    Request::Send(sub) => Ok(Update::Sent(sub.message.clone(), s.api::<Value>(&cmd).await.map(|_| ()))),
                    _ => {
                        if let Err(error) = s.api::<Value>(&cmd).await {
                            sink.put(Update::Error(error)).await;
                        }
                        continue;
                    }
                };
                sink.put(result.unwrap_or_else(Update::Error)).await;
            }
            result = s.watch(stamp, after, &mut legacy) => {
                let (next, cursor, folds) = result?;
                after = Some(cursor);
                if !folds.is_empty() { sink.put(Update::Folds(folds)).await; }
                if next[0] != stamp[0] {
                    sink.put(Update::Inbox(s.api(&Request::Inbox).await?)).await;
                }
                if next[1] != stamp[1] || last_catalog.elapsed() >= Duration::from_secs(30) {
                    sink.put(Update::Catalog(s.api(&Request::Catalog).await?)).await;
                    last_catalog = std::time::Instant::now();
                }
                stamp = next;
            }
        }
        if sink.tx.is_closed() {
            return Ok(());
        }
    }
}
