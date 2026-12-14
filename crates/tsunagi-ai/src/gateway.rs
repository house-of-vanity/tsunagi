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
        .route("/api/v1/models", get(local_models))
        .route("/api/v1/chat/completions", post(local_chat))
        .route("/api/{alias}/v1/models", get(local_models))
        .route("/api/{alias}/v1/chat/completions", post(local_chat))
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

pub(super) fn owner_router(state: Shared) -> Router {
    Router::new()
        .route(
            "/p/{profile}/v1/session",
            get(|| async { StatusCode::NO_CONTENT }),
        )
        .route(
            "/p/{profile}/n/{network}/v1/session",
            get(|| async { StatusCode::NO_CONTENT }),
        )
        .route("/p/{profile}/v1/models", get(models))
        .route("/p/{profile}/v1/chat/completions", post(chat))
        .route("/p/{profile}/v1/chats", post(chat_state))
        .route("/p/{profile}/v1/native", post(native_chat))
        .route("/p/{profile}/n/{network}/v1/models", get(models))
        .route("/p/{profile}/n/{network}/v1/chat/completions", post(chat))
        .route("/p/{profile}/n/{network}/v1/chats", post(chat_state))
        .layer(DefaultBodyLimit::max(tsunagi::config::AI_REQUEST_LIMIT))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            authorize_owner,
        ))
        .with_state(state)
}

async fn authorize_owner(State(state): State<Shared>, req: Request, next: Next) -> Response {
    let Some(s) = state.upgrade() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if !s.agent.plugins().airs {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let Some(profile) = req
        .uri()
        .path()
        .split('/')
        .nth(2)
        .and_then(|p| p.parse::<EndpointId>().ok())
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if !s.agent.profiles().await.is_ok_and(|p| p.active == profile) {
        return StatusCode::CONFLICT.into_response();
    }
    if req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        != Some(s.workspace_token(profile).as_str())
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    next.run(req).await
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum ChatAction {
    List,
    Get {
        home: String,
        id: String,
    },
    Save {
        home: String,
        id: String,
        expected: u64,
        chat: Option<Value>,
    },
}

async fn native_chat(
    State(state): State<Shared>,
    Path(route): Path<Route>,
    Json(cmd): Json<crate::conversation::Request>,
) -> Result<Response, ApiError> {
    let (service, scope) = resolve(&state, &route).await?;
    let value = crate::conversation::handle(&service, scope.profile, cmd)
        .await
        .map_err(|e| ApiError(StatusCode::CONFLICT, e))?;
    Ok(Json(value).into_response())
}

async fn chat_state(
    State(state): State<Shared>,
    Path(route): Path<Route>,
    Json(cmd): Json<ChatAction>,
) -> Result<Response, ApiError> {
    use tsunagi::ai::{ObjectId, ObjectKind};
    let (svc, _) = resolve(&state, &route).await?;
    let p = parse_peer(route.profile.as_deref().unwrap_or_default())?;
    let object = |home: &str, id: &str| -> Result<ObjectId, ApiError> {
        Ok(ObjectId {
            kind: ObjectKind::Chat,
            home: parse_peer(home)?,
            id: parse_id(id)?,
        })
    };
    let error = |e: tsunagi::Error| ApiError(StatusCode::CONFLICT, e.to_string());
    let row = match cmd {
        ChatAction::List => {
            let index = svc
                .agent
                .ai_object_index(p)
                .await
                .map_err(error)?
                .into_iter()
                .filter(|(k, _)| k.kind == ObjectKind::Chat)
                .map(|(k, v)| json!({"id":hex::encode(k.id),"home":k.home.to_string(),"version":v}))
                .collect::<Vec<_>>();
            return Ok(
                Json(json!({"device":svc.agent.endpoint_id().to_string(),"objects":index}))
                    .into_response(),
            );
        }
        ChatAction::Get { home, id } => svc
            .agent
            .ai_object(p, object(&home, &id)?)
            .await
            .map_err(error)?
            .ok_or(ApiError(StatusCode::NOT_FOUND, "Unknown chat".into()))?,
        ChatAction::Save {
            home,
            id,
            expected,
            chat,
        } => svc
            .agent
            .write_ai_object(
                p,
                object(&home, &id)?,
                expected,
                chat.map(|v| v.to_string()),
            )
            .await
            .map_err(error)?,
    };
    let chat = row
        .content
        .as_deref()
        .map(serde_json::from_str::<Value>)
        .transpose()
        .map_err(|_| {
            ApiError(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Invalid stored conversation".into(),
            )
        })?;
    Ok(Json(json!({"version":row.version,"chat":chat})).into_response())
}

async fn admit_browser(State(state): State<Shared>, req: Request, next: Next) -> Response {
    if !state.upgrade().is_some_and(|s| s.agent.plugins().airs) {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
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
    alias: Option<String>,
    profile: Option<String>,
    network: Option<String>,
    peer: Option<String>,
    endpoint: Option<String>,
}

// Resolve grants against live profile/network authorization on every request. An old
// alias must never retain access after a provider is deleted or a device unpaired.
async fn local_routes(
    state: &Shared,
    alias: Option<&str>,
) -> Result<(Arc<Service>, Vec<crate::local_api::Grant>), ApiError> {
    let service = state
        .upgrade()
        .ok_or_else(|| ApiError(StatusCode::SERVICE_UNAVAILABLE, "Agent stopped".into()))?;
    let profile = service.active_profile().await?;
    let snapshot = service
        .snapshot(crate::management::Scope {
            profile,
            network: None,
        })
        .await?;
    let (_, mut grants, _) = service.local_api.info(profile).await;
    grants.retain(|g| {
        alias.is_none_or(|a| a == g.alias)
            && snapshot
                .mine
                .iter()
                .chain(&snapshot.rows)
                .any(|r| r.peer == g.peer.to_string() && r.id == hex::encode(g.endpoint))
    });
    if grants.is_empty() {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            "Local API is not enabled for this endpoint".into(),
        ));
    }
    Ok((service, grants))
}
async fn local_models(
    State(state): State<Shared>,
    Path(route): Path<Route>,
) -> Result<Response, ApiError> {
    let (service, grants) = local_routes(&state, route.alias.as_deref()).await?;
    let scoped = route.alias.is_some();
    let results = stream::iter(grants.into_iter().map(|grant| {
        let service = &service;

        async move {
            let scope = crate::management::Scope { profile:grant.profile, network:None };
            let models = service.models(scope, grant.peer, grant.endpoint, true).await?;
            Ok::<_, ApiError>(models.into_iter().map(|m| json!({"object":"model", "id":if scoped { m.id } else { format!("{}/{}",grant.alias,m.id) }, "owned_by":grant.alias})).collect::<Vec<_>>())
        }
    })).buffer_unordered(8).collect::<Vec<_>>().await;
    let mut data = Vec::new();
    for result in results {
        match result {
            Ok(rows) => data.extend(rows),
            Err(e) if scoped => return Err(e),
            Err(_) => {}
        }
    }
    Ok(Json(json!({"object":"list","data":data})).into_response())
}
async fn local_chat(
    State(state): State<Shared>,
    Path(route): Path<Route>,
    body: axum::body::Bytes,
) -> Result<Response, ApiError> {
    let mut value: Value = serde_json::from_slice(&body)
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "Invalid JSON request".into()))?;
    let model = value["model"]
        .as_str()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| ApiError(StatusCode::BAD_REQUEST, "Model id is required".into()))?;
    let (alias, model) = match route.alias.as_deref() {
        Some(alias) => (alias, model),
        None => model.split_once('/').ok_or_else(|| {
            ApiError(
                StatusCode::BAD_REQUEST,
                "Use a model id from /api/v1/models".into(),
            )
        })?,
    };
    if model.is_empty() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "Model id is required".into(),
        ));
    }
    let (service, grants) = local_routes(&state, Some(alias)).await?;
    let grant = grants
        .first()
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "Unknown endpoint".into()))?;
    let scope = crate::management::Scope {
        profile: grant.profile,
        network: None,
    };
    value["model"] = model.to_owned().into();
    let reply = service
        .invoke(
            scope,
            grant.peer,
            AiCall::Chat {
                endpoint: grant.endpoint,
                json: value.to_string().into_bytes(),
            },
            true,
        )
        .await?;
    reply_response(reply)
}
fn reply_response(reply: AiReply) -> Result<Response, ApiError> {
    let status =
        StatusCode::from_u16(reply.status).map_err(|_| "Invalid provider status".to_owned())?;
    let stream = tokio_stream::wrappers::ReceiverStream::new(reply.body)
        .map(|item| item.map_err(std::io::Error::other));
    Ok((
        status,
        [(header::CONTENT_TYPE, reply.content_type)],
        Body::from_stream(stream),
    )
        .into_response())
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
async fn resolve(
    state: &Shared,
    route: &Route,
) -> Result<(Arc<Service>, crate::management::Scope), ApiError> {
    let svc = state
        .upgrade()
        .ok_or_else(|| ApiError(StatusCode::SERVICE_UNAVAILABLE, "Agent stopped".into()))?;
    let network = route
        .network
        .as_ref()
        .map(|n| n.parse::<NetworkId>())
        .transpose()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "Invalid network id".into()))?;
    let active = svc
        .agent
        .profiles()
        .await
        .map_err(|e| ApiError(StatusCode::SERVICE_UNAVAILABLE, e.to_string()))?
        .active;
    if route
        .profile
        .as_ref()
        .is_some_and(|p| p != &active.to_string())
    {
        return Err(ApiError(StatusCode::CONFLICT, "Profile changed".into()));
    }
    Ok((
        svc,
        crate::management::Scope {
            profile: active,
            network,
        },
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
    let (service, n) = resolve(&state, &route).await?;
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
    let private = route.profile.is_some();
    let owned: std::collections::BTreeSet<_> = snapshot
        .mine
        .iter()
        .map(|r| (r.peer.clone(), r.id.clone()))
        .collect();
    let mut rows = snapshot.rows;
    if private {
        for own in snapshot.mine {
            if !rows.iter().any(|r| r.peer == own.peer && r.id == own.id) {
                rows.push(own);
            }
        }
    }
    let results = stream::iter(rows.into_iter().map(|row| {
        let service = service.clone();
        let mine=private && owned.contains(&(row.peer.clone(),row.id.clone()));
        let local = row.peer == snapshot.device;
        let provider = row.provider(mine);
        async move {
            if !row.online {return None;}
            let peer=parse_peer(&row.peer).ok()?;
            let id=parse_id(&row.id).ok()?;
            let models=service.models(n,peer,id,private).await.ok()?;
            let source = format!("{} / {}", row.peer_name, row.name);
            Some(models.into_iter().map(|m| {
                let alias = format!("{}/{}/{}", row.peer, row.id, m.id);
                let label = if m.id == "auto" { &row.name } else { &m.id };
                json!({
                    "id": alias, "name": format!("{label} · {}", row.peer_name),
                    "object": "model", "owned_by": row.peer, "kind": m.kind,
                    "tsunagi": { "name": m.id, "kind":m.kind, "badge": row.badge,"owned":mine,"online":true,
                        "source": source, "status": m.test.status, "provider": provider,
                        "local": local, "host": row.peer_name, "endpoint": row.name }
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
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Result<Response, ApiError> {
    let (service, n) = resolve(&state, &route).await?;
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
        .invoke_session(
            n,
            peer,
            AiCall::Chat {
                endpoint: id,
                json: value.to_string().into_bytes(),
            },
            route.profile.is_some(),
            headers
                .get("x-tsunagi-chat")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| parse_id(&s.replace('-', "")).ok()),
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
