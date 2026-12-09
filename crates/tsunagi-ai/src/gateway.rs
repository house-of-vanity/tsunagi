use crate::{Service, registry::parse_id};
use axum::{
    Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, Path, Request, State},
    http::{StatusCode, header, uri::Authority},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use futures_util::{StreamExt, stream};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::{Arc, Weak};
use tsunagi::{
    NetworkId,
    ai::{AiCall, AiReply},
    iroh_types::EndpointId,
};
type Shared = Weak<Service>;

pub(super) fn router(state: Shared) -> Router {
    Router::new()
        .route("/n/{network}/v1/models", get(models))
        .route("/n/{network}/e/{peer}/{endpoint}/v1/models", get(models))
        .route("/n/{network}/v1/chat/completions", post(chat))
        .route(
            "/n/{network}/e/{peer}/{endpoint}/v1/chat/completions",
            post(chat),
        )
        .layer(DefaultBodyLimit::max(tsunagi::config::AI_REQUEST_LIMIT))
        .layer(middleware::from_fn_with_state(state.clone(), admit_browser))
        .with_state(state)
}

async fn admit_browser(State(state): State<Shared>, req: Request, next: Next) -> Response {
    let authority = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<Authority>().ok())
        .or_else(|| req.uri().authority().cloned());
    if state.upgrade().is_some_and(|s| s.loopback_only())
        && !authority.as_ref().is_some_and(|a| {
            let host = a.host().trim_matches(['[', ']']);
            host.eq_ignore_ascii_case("localhost")
                || host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        })
    {
        return ApiError(
            StatusCode::FORBIDDEN,
            "Use the local gateway address".into(),
        )
        .into_response();
    }
    if let Some(origin) = req.headers().get(header::ORIGIN) {
        let origin = origin
            .to_str()
            .ok()
            .and_then(|s| s.parse::<axum::http::Uri>().ok());
        if !origin.as_ref().is_some_and(|o| {
            o.scheme_str() == Some("http")
                && o.authority() == authority.as_ref()
                && o.authority().is_some()
        }) {
            return ApiError(
                StatusCode::FORBIDDEN,
                "Cross-origin gateway access denied".into(),
            )
            .into_response();
        }
    }
    next.run(req).await
}

#[derive(Deserialize)]
struct Route {
    network: String,
    peer: Option<String>,
    endpoint: Option<String>,
}
struct ApiError(StatusCode, String);
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.0,
            Json(json!({"error":{"message":self.1,"type":"api_error","code":self.0.as_u16()}})),
        )
            .into_response()
    }
}
impl From<String> for ApiError {
    fn from(s: String) -> Self {
        Self(StatusCode::BAD_GATEWAY, s)
    }
}
fn resolve(state: &Shared, route: &Route) -> Result<(Arc<Service>, NetworkId), ApiError> {
    Ok((
        state
            .upgrade()
            .ok_or_else(|| ApiError(StatusCode::SERVICE_UNAVAILABLE, "Agent stopped".into()))?,
        route
            .network
            .parse()
            .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "Invalid network id".into()))?,
    ))
}
fn parse_peer(peer: &str) -> Result<EndpointId, ApiError> {
    peer.parse()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "Invalid peer id".into()))
}
pub(super) async fn collect(mut reply: AiReply) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    while let Some(chunk) = reply.body.recv().await {
        let chunk = chunk?;
        if out.len() + chunk.len() > 4 * 1024 * 1024 {
            return Err("Provider response exceeds limit".into());
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

async fn models(
    State(state): State<Shared>,
    Path(route): Path<Route>,
) -> Result<Response, ApiError> {
    let (service, n) = resolve(&state, &route)?;
    let snapshot = service.snapshot(n).await?;
    if let (Some(peer), Some(id)) = (&route.peer, &route.endpoint) {
        let models = service
            .models(n, parse_peer(peer)?, parse_id(id)?, false)
            .await?;
        let data = models
            .into_iter()
            .map(|m| json!({"id":m.id,"object":"model","owned_by":peer,"kind":m.kind}))
            .collect::<Vec<_>>();
        return Ok(Json(json!({"object":"list","data":data})).into_response());
    }
    let results = stream::iter(snapshot.rows.into_iter().map(|row| {
        let service = service.clone();
        async move {
            let models = if row.online {
                let peer = parse_peer(&row.peer).ok()?;
                let id = parse_id(&row.id).ok()?;
                // Use the ordinary authenticated request deadline even on a slow relay.
                // Keep the last catalog after a transient provider or transport error.
                service.models(n, peer, id, false).await.unwrap_or(row.models)
            } else {
                row.models
            };
            let source = format!("{} / {}", row.peer_name, row.name);
            Some(models.into_iter().map(|m| {
                let alias = format!("{}/{}/{}", row.peer, row.id, m.id);
                json!({
                    "id": alias, "name": format!("{} · {} · {}", m.id, source, m.test.status),
                    "object": "model", "owned_by": row.peer, "kind": m.kind,
                    "tsunagi": { "name": m.id, "badge": row.badge, "source": source, "status": m.test.status }
                })
            }).collect::<Vec<_>>())
        }
    })).buffer_unordered(8).collect::<Vec<_>>().await;
    Ok(Json(
        json!({"object":"list","data":results.into_iter().flatten().flatten().collect::<Vec<_>>()}),
    )
    .into_response())
}

async fn chat(
    State(state): State<Shared>,
    Path(route): Path<Route>,
    body: axum::body::Bytes,
) -> Result<Response, ApiError> {
    let (service, n) = resolve(&state, &route)?;
    let mut value: Value = serde_json::from_slice(&body)
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "Invalid JSON request".into()))?;
    let model = value["model"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError(StatusCode::BAD_REQUEST, "Model id is required".into()))?;
    let (peer, id) = if let (Some(peer), Some(id)) = (route.peer, route.endpoint) {
        (parse_peer(&peer)?, parse_id(&id)?)
    } else {
        let mut parts = model.splitn(3, '/');
        let peer = parse_peer(parts.next().unwrap_or_default())?;
        let id = parse_id(parts.next().unwrap_or_default())?;
        let model = parts
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ApiError(
                    StatusCode::BAD_REQUEST,
                    "Expected a model id from this network catalog".into(),
                )
            })?
            .to_owned();
        value["model"] = model.into();
        (peer, id)
    };
    let reply = service
        .invoke(
            n,
            peer,
            AiCall::Chat {
                endpoint: id,
                json: value.to_string().into_bytes(),
            },
            false,
        )
        .await?;
    let status =
        StatusCode::from_u16(reply.status).map_err(|_| "Invalid provider status".to_owned())?;
    let content_type = reply.content_type;
    let stream = tokio_stream::wrappers::ReceiverStream::new(reply.body)
        .map(|item| item.map_err(std::io::Error::other));
    Ok((
        status,
        [(header::CONTENT_TYPE, content_type)],
        Body::from_stream(stream),
    )
        .into_response())
}
