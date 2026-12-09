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
use std::{path::PathBuf, process::Stdio, time::Duration};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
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

pub(super) async fn chat(endpoint: &Endpoint, json: &[u8]) -> Result<AiReply, String> {
    let mut res = worker_request(endpoint, reqwest::Method::POST, "chat")?
        .header("content-type", "application/json")
        .body(json.to_vec())
        .send()
        .await
        .map_err(|_| "Codex worker is offline")?;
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
    command: PathBuf,
    key: String,
    slots: std::sync::Arc<tokio::sync::Semaphore>,
}
/// Serve one locally selected Codex command as the current OS user.
/// The parent receives the randomly generated loopback rendezvous through stdout.
pub async fn worker(command: PathBuf) -> Result<(), String> {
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
        .route("/status", get(check))
        .route("/chat", post(run))
        .layer(DefaultBodyLimit::max(tsunagi::config::AI_REQUEST_LIMIT))
        .with_state(Worker {
            command,
            key,
            slots: std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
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
async fn check(State(w): State<Worker>, headers: HeaderMap) -> Response {
    if !authorized(&w, &headers) {
        return error(StatusCode::UNAUTHORIZED, "Worker authentication failed");
    }
    let Ok(_slot) = w.slots.try_acquire_owned() else {
        return error(StatusCode::TOO_MANY_REQUESTS, "Codex worker busy");
    };
    Json(codex_cli::inspect(&w.command).await).into_response()
}
async fn run(State(w): State<Worker>, headers: HeaderMap, Json(req): Json<Value>) -> Response {
    if !authorized(&w, &headers) {
        return error(StatusCode::UNAUTHORIZED, "Worker authentication failed");
    }
    let Ok(permit) = w.slots.try_acquire_owned() else {
        return error(StatusCode::TOO_MANY_REQUESTS, "Codex worker busy");
    };
    if req["model"] != "auto" || req["messages"].as_array().is_none_or(Vec::is_empty) {
        return error(
            StatusCode::BAD_REQUEST,
            "Codex requires model auto and messages",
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
            "Unsupported Codex request option or client tool",
        );
    }
    if crate::codex_cli::login(&w.command).await != crate::codex_cli::CliStatus::SignedIn {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": {
                "type": "provider_error",
                "code": "codex_login_required",
                "message": "Codex login unavailable. Run codex login as the endpoint owner"
            }})),
        )
            .into_response();
    }
    let mut cmd = crate::codex_cli::command(&w.command);
    cmd.args([
        "exec",
        "--json",
        "--ephemeral",
        "--skip-git-repo-check",
        "--sandbox",
        "read-only",
        "--disable",
        "shell_tool",
        "--disable",
        "apps",
        "--disable",
        "computer_use",
        "--disable",
        "browser_use",
        "-",
    ]);
    let Ok(mut child) = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
    else {
        return error(StatusCode::SERVICE_UNAVAILABLE, "Cannot start Codex CLI");
    };
    let (Some(mut input), Some(output)) = (child.stdin.take(), child.stdout.take()) else {
        return error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Missing Codex process pipes",
        );
    };
    let messages = req["messages"].to_string();
    let streaming = req["stream"].as_bool().unwrap_or(false);
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<bytes::Bytes, std::io::Error>>(4);
    tokio::spawn(async move {
        let _slot = permit;
        let generate = async {
            input.write_all(messages.as_bytes()).await?;
            drop(input);
            let mut reader = BufReader::new(output);
            let mut full = String::new();
            let mut usage = Value::Null;
            let completion = hex::encode(rand::random::<[u8; 12]>());
            let created = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let chunk = |delta: Value, finish: Value, usage: &Value| json!({"id":completion,"object":"chat.completion.chunk","created":created,"model":"auto","choices":[{"index":0,"delta":delta,"finish_reason":finish}],"usage":usage});
            let send = |text: String| {
                let tx = tx.clone();
                async move {
                    tx.send(Ok(text.into()))
                        .await
                        .map_err(|_| std::io::Error::other("cancelled"))
                }
            };
            let mut line = Vec::new();
            loop {
                use tokio::io::AsyncReadExt;
                line.clear();
                let n = (&mut reader)
                    .take(4 * 1024 * 1024)
                    .read_until(b'\n', &mut line)
                    .await?;
                if n == 0 {
                    break;
                }
                if n >= 4 * 1024 * 1024 {
                    return Err(std::io::Error::other("Codex event too large"));
                }
                let Ok(ev) = serde_json::from_slice::<Value>(&line) else {
                    continue;
                };
                match ev["type"].as_str() {
                    Some("item.updated" | "item.completed")
                        if ev["item"]["type"] == "agent_message" =>
                    {
                        if let Some(text) = ev["item"]["text"].as_str() {
                            let delta = text.strip_prefix(&full).unwrap_or(text);
                            if streaming && !delta.is_empty() {
                                send(format!(
                                    "data: {}\n\n",
                                    chunk(json!({"content":delta}), Value::Null, &Value::Null)
                                ))
                                .await?
                            }
                            full = text.to_owned();
                        }
                    }
                    Some("turn.completed") => {
                        let u = &ev["usage"];
                        usage = json!({"prompt_tokens":u["input_tokens"],"completion_tokens":u["output_tokens"],"total_tokens":u["input_tokens"].as_u64().zip(u["output_tokens"].as_u64()).map(|(a,b)|a.saturating_add(b))});
                    }
                    Some("error" | "turn.failed") => {
                        return Err(std::io::Error::other("Codex turn failed"));
                    }
                    _ => {}
                }
            }
            if !child.wait().await?.success() || full.is_empty() {
                return Err(std::io::Error::other("Codex returned no answer"));
            }
            if streaming {
                send(format!(
                    "data: {}\n\ndata: [DONE]\n\n",
                    chunk(json!({}), json!("stop"), &usage)
                ))
                .await?
            } else {
                send(json!({"id":completion,"object":"chat.completion","created":created,"model":"auto","choices":[{"index":0,"message":{"role":"assistant","content":full},"finish_reason":"stop"}],"usage":usage}).to_string()).await?
            }
            Ok::<_, std::io::Error>(())
        };
        let outcome = tokio::select! {_=tx.closed()=>return,result=tokio::time::timeout(Duration::from_secs(600),generate)=>result};
        if !matches!(outcome, Ok(Ok(()))) {
            let detail = json!({"error":{"message":"Codex execution failed or timed out","type":"provider_error"}});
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
