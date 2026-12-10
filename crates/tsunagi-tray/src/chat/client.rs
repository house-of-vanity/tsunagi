use eframe::egui;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::time::Duration;
use tokio::sync::mpsc;
use tsunagi::identity::{ProfileAction, ProfileInfo};
use tsunagi::iroh_types::EndpointId;
use tsunagi_ai::conversation::{ChatRef, Choice, Page, Request, Summary};

pub(super) enum Update {
    Connected(EndpointId, EndpointId, String),
    Profiles(Vec<ProfileInfo>),
    Switched(Result<(), String>),
    Offline(String),
    Inbox(Vec<Summary>),
    Catalog(Vec<Choice>),
    Page(ChatRef, Option<usize>, Page),
    Models(String, Result<Vec<String>, String>),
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
    async fn connect() -> Result<Self, String> {
        let socket = crate::agent::resolve_socket();
        let profiles = tsunagi::ipc::profiles(&socket, tsunagi::identity::ProfileAction::List)
            .await
            .map_err(|e| e.to_string())?;
        let p = profiles.active;
        let view = crate::ai::request(
            &format!("profile.{p}"),
            tsunagi_ai::Command::Workspace,
            Some(p.to_string()),
        )
        .await?;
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
    async fn api<T: DeserializeOwned>(&self, cmd: &Request) -> Result<T, String> {
        let response = self
            .http
            .post(&self.url)
            .bearer_auth(&self.key)
            .json(cmd)
            .send()
            .await
            .map_err(|_| "Агент недоступен")?;
        if !response.status().is_success() {
            let v: Value = response.json().await.unwrap_or_default();
            return Err(v["error"]["message"]
                .as_str()
                .unwrap_or("Профиль изменился или агент недоступен")
                .to_owned());
        }
        response
            .json()
            .await
            .map_err(|_| "Некорректный ответ агента".into())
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
    pub switch: mpsc::Sender<EndpointId>,
}
impl Client {
    pub fn spawn(handle: &tokio::runtime::Handle, ctx: &egui::Context) -> Self {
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
                    let s = Session::connect().await?;
                    sink.put(Update::Connected(s.profile, s.device, s.name.clone()))
                        .await;
                    sink.put(Update::Profiles(s.profiles.clone())).await;
                    follow(s, &sink, &mut commands).await
                };
                tokio::select! {
                    biased;
                    next = switches.recv() => {
                        let Some(id) = next else {break};
                        let result = tsunagi::ipc::profiles(&crate::agent::resolve_socket(),ProfileAction::Select(id)).await;
                        sink.put(Update::Switched(result.map(|_| ()).map_err(|e| e.to_string()))).await;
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
async fn follow(
    s: Session,
    sink: &Sink,
    commands: &mut mpsc::Receiver<(EndpointId, Request)>,
) -> Result<(), String> {
    let s = std::sync::Arc::new(s);
    let mut stamp = [0; 2];
    let mut last_catalog = std::time::Instant::now();
    let mut probes = tokio::task::JoinSet::new();
    loop {
        let watch = Request::Watch { since: stamp };
        tokio::select! {
            biased;
            cmd = commands.recv() => {
                let Some((profile, cmd)) = cmd else { return Ok(()) };
                if profile != s.profile {
                    continue;
                }
                let result = match &cmd {
                    Request::Page { chat, end } => s.api(&cmd).await.map(|page| Update::Page(chat.clone(), *end, page)),
                    Request::Models { peer, endpoint } => {
                        let key = format!("{peer}/{endpoint}/");
                        if probes.len() < 8 {
                            let session = s.clone();
                            probes.spawn(async move { Update::Models(key, session.api(&cmd).await) });
                        } else {
                            sink.put(Update::Models(key, Err("Повторите выбор модели".into()))).await;
                        }
                        continue;
                    }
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
            Some(Ok(update)) = probes.join_next(), if !probes.is_empty() => sink.put(update).await,
            result = s.api::<[u64; 2]>(&watch) => {
                let next = result?;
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
