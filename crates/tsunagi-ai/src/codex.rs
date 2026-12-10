//! Owner-side bridge. The mesh service can contact only the loopback worker.
//! The executable and working directory are supplied by the local worker's owner.
use super::{
    Endpoint,
    codex_cli::{self, CliStatus},
};
use axum::{
    Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde_json::{Value, json};
use std::{path::PathBuf, time::Duration};

use tokio_stream::wrappers::ReceiverStream;
use tsunagi::ai::AiReply;

fn worker_request(
    endpoint: &Endpoint,
    method: reqwest::Method,
    route: &str,
) -> Result<reqwest::RequestBuilder, String> {
    let addr = endpoint
        .address
        .parse::<std::net::SocketAddr>()
        .map_err(|_| "Start the Codex worker as the publishing user")?;
    if !addr.ip().is_loopback() {
        return Err("Codex worker must be on loopback".into());
    }
    let key = endpoint
        .key
        .as_deref()
        .ok_or("Missing Codex worker credential")?;
    let http = crate::http_client()?
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| "Cannot create Codex client")?;
    Ok(http
        .request(method, format!("http://{addr}/{route}"))
        .bearer_auth(key))
}

pub(super) async fn ready(endpoint: &Endpoint) -> Result<(), String> {
    let reply = worker_request(endpoint, reqwest::Method::GET, "ready")?
        .send()
        .await
        .map_err(|e| {
            if e.is_connect() {
                "CLI worker refused connection"
            } else {
                "CLI worker unavailable"
            }
        })?;
    if reply.status().is_success() {
        return Ok(());
    }
    if reply.status() == StatusCode::NOT_FOUND
        && status(endpoint).await == Some(CliStatus::SignedIn)
    {
        return Ok(());
    }
    Err("CLI login unavailable".into())
}

pub(super) async fn status(endpoint: &Endpoint) -> Option<CliStatus> {
    let response = worker_request(endpoint, reqwest::Method::GET, "status")
        .ok()?
        .timeout(Duration::from_secs(14))
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?;
    if response.content_length()? > 128 {
        return None;
    }
    response.json().await.ok()
}

pub(super) async fn chat(
    endpoint: &Endpoint,
    json: &[u8],
    chat: Option<[u8; 16]>,
) -> Result<AiReply, String> {
    let mut req = worker_request(endpoint, reqwest::Method::POST, "chat")?;
    if let (Some(chat), Some(profile)) = (chat, endpoint.profile) {
        req = req.header(
            "x-tsunagi-session",
            format!(
                "{profile}/{}/{}",
                hex::encode(endpoint.meta.id),
                hex::encode(chat)
            ),
        );
    }
    let mut res = req
        .header("content-type", "application/json")
        .body(json.to_vec())
        .send()
        .await
        .map_err(|e| {
            if e.is_connect() {
                "CLI worker refused connection"
            } else {
                "CLI transport interrupted"
            }
        })?;
    let status = res.status().as_u16();
    let content_type = res
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json")
        .to_owned();
    let (tx, body) = tokio::sync::mpsc::channel(4);
    tokio::spawn(async move {
        loop {
            match tokio::select! {_=tx.closed()=>break,v=res.chunk()=>v} {
                Ok(Some(chunk)) => {
                    if tx.send(Ok(chunk)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    let _ = tx.send(Err("Codex worker disconnected".into())).await;
                    break;
                }
            }
        }
    });
    Ok(AiReply {
        status,
        content_type,
        body,
    })
}

#[derive(Clone)]
struct Worker {
    kind: codex_cli::CliKind,
    command: PathBuf,
    key: String,
    login: std::sync::Arc<tokio::sync::Mutex<Option<(std::time::Instant, CliStatus)>>>,
    slots: std::sync::Arc<tokio::sync::Semaphore>,
    sessions: std::sync::Arc<std::sync::Mutex<std::collections::BTreeMap<String, NativeSession>>>,
}

struct NativeSession {
    thread: String,
    count: usize,
    digest: [u8; 32],
}

fn digest(messages: &[Value]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    for msg in messages {
        let json = msg.to_string();
        hash.update(json.len().to_be_bytes());
        hash.update(json.as_bytes());
    }
    hash.finalize().into()
}

impl NativeSession {
    fn suffix<'a>(&self, messages: &'a [Value]) -> Option<&'a [Value]> {
        (messages.len() > self.count && digest(&messages[..self.count]) == self.digest)
            .then(|| &messages[self.count..])
    }
}

/// Serve one locally selected Codex command as the current OS user.
/// The parent receives the randomly generated loopback rendezvous through stdout.
pub async fn worker(command: PathBuf) -> Result<(), String> {
    cli_worker(command, codex_cli::CliKind::Codex).await
}
/// Start a loopback worker for a CLI installed under the interactive OS account.
pub async fn cli_worker(command: PathBuf, kind: codex_cli::CliKind) -> Result<(), String> {
    let listen = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let address = listen.local_addr().map_err(|e| e.to_string())?;
    let key = hex::encode(rand::random::<[u8; 32]>());
    // A private inherited pipe, never the log sink. Refuse an interactive terminal.
    use std::io::{IsTerminal, Write};
    if std::io::stdout().is_terminal() {
        return Err("Start the worker from endpoint management".into());
    }
    writeln!(
        std::io::stdout().lock(),
        "{}",
        json!({"address":address,"key":key})
    )
    .map_err(|e| e.to_string())?;
    let router = Router::new()
        .route("/ready", get(ready_worker))
        .route("/status", get(check))
        .route("/chat", post(run))
        .layer(DefaultBodyLimit::max(tsunagi::config::AI_REQUEST_LIMIT))
        .with_state(Worker {
            kind,
            command,
            key,
            login: Default::default(),
            slots: std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
            sessions: Default::default(),
        });
    axum::serve(listen, router).await.map_err(|e| e.to_string())
}
fn error(status: StatusCode, message: &str) -> Response {
    (
        status,
        Json(json!({"error":{"type":"provider_error","message":message}})),
    )
        .into_response()
}
fn authorized(w: &Worker, headers: &HeaderMap) -> bool {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        == Some(w.key.as_str())
}
async fn ready_worker(State(w): State<Worker>, headers: HeaderMap) -> StatusCode {
    if !authorized(&w, &headers) {
        return StatusCode::UNAUTHORIZED;
    }
    let mut cached = w.login.lock().await;
    let status = match *cached {
        Some((at, status)) if at.elapsed() < Duration::from_secs(30) => status,
        _ => {
            let status = codex_cli::login(&w.command, w.kind).await;
            *cached = Some((std::time::Instant::now(), status));
            status
        }
    };
    if status == CliStatus::SignedIn {
        StatusCode::NO_CONTENT
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}
async fn check(State(w): State<Worker>, headers: HeaderMap) -> Response {
    if !authorized(&w, &headers) {
        return error(StatusCode::UNAUTHORIZED, "Worker authentication failed");
    }
    let Ok(_slot) = w.slots.try_acquire_owned() else {
        return error(StatusCode::TOO_MANY_REQUESTS, "CLI worker busy");
    };
    Json(codex_cli::inspect_kind(&w.command, w.kind).await).into_response()
}
async fn run(State(w): State<Worker>, headers: HeaderMap, Json(req): Json<Value>) -> Response {
    if !authorized(&w, &headers) {
        return error(StatusCode::UNAUTHORIZED, "Worker authentication failed");
    }
    let Ok(permit) = w.slots.try_acquire_owned() else {
        return error(StatusCode::TOO_MANY_REQUESTS, "CLI worker busy");
    };
    if req["model"] != "auto" || req["messages"].as_array().is_none_or(Vec::is_empty) {
        return error(
            StatusCode::BAD_REQUEST,
            "CLI requires model auto and messages",
        );
    }
    if req.as_object().is_none_or(|o| {
        o.keys().any(|k| {
            !matches!(
                k.as_str(),
                "model" | "messages" | "stream" | "stream_options" | "user"
            )
        })
    }) {
        return error(
            StatusCode::BAD_REQUEST,
            "Unsupported CLI request option or client tool",
        );
    }
    if crate::codex_cli::login(&w.command, w.kind).await != crate::codex_cli::CliStatus::SignedIn {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": {
                "type": "provider_error",
                "code": format!("{}_login_required",w.kind.binary()),
                "message": format!("Sign in to {} on the serving device",w.kind.binary())
            }})),
        )
            .into_response();
    }
    let chat = headers
        .get("x-tsunagi-session")
        .and_then(|v| v.to_str().ok())
        .filter(|s| s.len() <= 150)
        .map(str::to_owned);
    let Some(messages) = req["messages"].as_array().cloned() else {
        return error(StatusCode::BAD_REQUEST, "Missing conversation");
    };
    let resume = chat.as_ref().and_then(|key| {
        let mut sessions = w.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let session = sessions.get(key)?;
        let suffix = session.suffix(&messages)?.to_vec();
        sessions.remove(key).map(|s| (s.thread, suffix))
    });
    let streaming = req["stream"].as_bool().unwrap_or(false);
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<bytes::Bytes, std::io::Error>>(4);
    tokio::spawn(async move {
        let _slot = permit;
        let mut answer = crate::native::Answer::new(&tx, streaming);
        let run = async {
            let history = Value::Array(messages.clone()).to_string();
            let thread = if let Some((id, suffix)) = resume {
                let prompt = Value::Array(suffix).to_string();
                match crate::native::turn(
                    w.kind,
                    &w.command,
                    &prompt,
                    Some(&id),
                    chat.is_some(),
                    &mut answer,
                )
                .await
                {
                    Ok(thread) => thread,
                    Err(_) if answer.text.is_empty() => {
                        crate::native::turn(
                            w.kind,
                            &w.command,
                            &history,
                            None,
                            chat.is_some(),
                            &mut answer,
                        )
                        .await?
                    }
                    Err(e) => return Err(e),
                }
            } else {
                crate::native::turn(
                    w.kind,
                    &w.command,
                    &history,
                    None,
                    chat.is_some(),
                    &mut answer,
                )
                .await?
            };
            answer.finish().await?;
            Ok::<_, std::io::Error>(thread)
        };
        let outcome = tokio::select! {_=tx.closed()=>return,result=tokio::time::timeout(Duration::from_secs(600),run)=>result};
        if let Ok(Ok(thread)) = outcome {
            let full = answer.text;
            if let (Some(key), Some(thread)) = (chat, thread) {
                let mut history = messages;
                history.push(json!({"role":"assistant", "content":full}));
                let mut sessions = w.sessions.lock().unwrap_or_else(|e| e.into_inner());
                if sessions.len() >= 256 {
                    sessions.pop_first();
                }
                sessions.insert(
                    key,
                    NativeSession {
                        thread,
                        count: history.len(),
                        digest: digest(&history),
                    },
                );
            }
        } else {
            let detail = json!({"error":{"message":"CLI generation failed or timed out","type":"provider_error"}});
            let text = if streaming {
                format!("data: {detail}\n\n")
            } else {
                detail.to_string()
            };
            let _ = tx.send(Ok(text.into())).await;
        }
    });
    let content_type = if streaming {
        "text/event-stream"
    } else {
        "application/json"
    };
    (
        [(header::CONTENT_TYPE, content_type)],
        Body::from_stream(ReceiverStream::new(rx)),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resume_requires_the_exact_confirmed_prefix_and_a_new_turn() {
        let history = vec![
            json!({"role":"user","content":"first"}),
            json!({"role":"assistant","content":"reply"}),
        ];
        let session = NativeSession {
            thread: "local".into(),
            count: history.len(),
            digest: digest(&history),
        };
        let mut next = history.clone();
        next.push(json!({"role":"user","content":"next"}));
        assert_eq!(session.suffix(&next), Some(&next[2..]));
        assert!(session.suffix(&history).is_none());
        next[1]["content"] = json!("edited");
        assert!(session.suffix(&next).is_none());
        assert!(session.suffix(&[]).is_none());
    }
}
