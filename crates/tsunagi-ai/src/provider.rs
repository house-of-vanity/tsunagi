use super::Endpoint;
use bytes::Bytes;
use serde_json::{Value, json};
use std::time::Duration;
use tsunagi::ai::{AiCall, AiReply, EndpointBadge};
pub(crate) fn api_root(input: &str) -> Result<String, String> {
    let url = reqwest::Url::parse(input).map_err(|_| "Enter an absolute HTTP or HTTPS base URL")?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("Use an HTTP(S) base URL without credentials, query or fragment".into());
    }
    let base = url.as_str().trim_end_matches('/');
    Ok(if base.ends_with("/v1") {
        base.to_owned()
    } else {
        format!("{base}/v1")
    })
}
pub(crate) fn one(value: Value) -> AiReply {
    let (tx, body) = tokio::sync::mpsc::channel(1);
    let _ = tx.try_send(Ok(Bytes::from(value.to_string())));
    AiReply {
        status: 200,
        content_type: "application/json".into(),
        body,
    }
}
pub(crate) async fn call_session(
    http: &reqwest::Client,
    endpoint: &Endpoint,
    call: AiCall,
    chat: Option<[u8; 16]>,
) -> Result<AiReply, String> {
    if endpoint.meta.badge == EndpointBadge::Local {
        return match call {
            AiCall::Models { .. } => {
                super::codex::ready(endpoint).await?;
                Ok(one(
                    json!({"object":"list","data":[{"id":"auto","object":"model","kind":"llm"}]}),
                ))
            }
            AiCall::Chat { json, .. } => super::codex::chat(endpoint, &json, chat).await,
        };
    }
    let base = api_root(&endpoint.address)?;
    let request = match call {
        AiCall::Models { .. } => http.get(format!("{base}/models")),
        AiCall::Chat { json, .. } => http
            .post(format!("{base}/chat/completions"))
            .header("Content-Type", "application/json")
            .body(json),
    };
    let request = if let Some(key) = &endpoint.key {
        request.bearer_auth(key)
    } else {
        request
    };
    let mut response = tokio::time::timeout(Duration::from_secs(120), request.send())
        .await
        .map_err(|_| "Provider timed out")?
        .map_err(|_| "Provider connection failed")?;
    let status = response.status().as_u16();
    let content_type = if response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(';').next() == Some("text/event-stream"))
    {
        "text/event-stream"
    } else {
        "application/json"
    }
    .into();
    let (tx, body) = tokio::sync::mpsc::channel(tsunagi::config::AI_QUEUE);
    tokio::spawn(async move {
        loop {
            let chunk = tokio::select! { _=tx.closed()=>break, chunk=response.chunk()=>chunk };
            match chunk {
                Ok(Some(chunk)) => {
                    if tx.send(Ok(chunk)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    let _ = tx.send(Err("Provider response interrupted".into())).await;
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
