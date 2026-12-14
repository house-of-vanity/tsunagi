//! A separate authenticated connection per call also gives cancellation a clear lifetime.
use super::{Agent, Inner};
use crate::{
    NetworkId,
    ai::{self, AiCall, AiHost, AiReply},
    config::{AI_QUEUE, AI_REQUEST_LIMIT},
    proto::{
        frame::{read_frame, write_frame},
        handshake,
        message::{decode, encode},
    },
};
use bytes::Bytes;
use iroh::{
    EndpointId,
    endpoint::{Connection, RecvStream, SendStream},
};
use std::{sync::Arc, time::Duration};
use tokio::{sync::mpsc, time::timeout};

const MAX_CALL_TIME: Duration = Duration::from_secs(30 * 60);
pub(super) const CONNECT_TIMEOUT: Duration = Duration::from_secs(90);
const FRAGMENT_SIZE: usize = 16 * 1024;
const REQUEST_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

fn reason(error: impl std::fmt::Display) -> String {
    error.to_string()
}

async fn write_request(send: &mut SendStream, call: AiCall, limit: usize) -> Result<(), String> {
    let (endpoint, chat, json) = match call {
        AiCall::Models { endpoint } => (endpoint, false, Vec::new()),
        AiCall::Chat { endpoint, json } => (endpoint, true, json),
    };
    if json.len() > AI_REQUEST_LIMIT || limit == 0 {
        return Err("AI request too large".into());
    }
    let header = encode(&(endpoint, chat, json.len() as u32)).map_err(reason)?;
    write_frame(send, &header, limit).await.map_err(reason)?;
    for chunk in json.chunks(limit.min(FRAGMENT_SIZE)) {
        write_frame(send, chunk, limit).await.map_err(reason)?;
    }
    Ok(())
}

async fn read_request(recv: &mut RecvStream, limit: usize) -> Result<AiCall, String> {
    let header = timeout(REQUEST_IDLE_TIMEOUT, read_frame(recv, 32))
        .await
        .map_err(|_| "AI request header timed out")?
        .map_err(reason)?;
    let (endpoint, chat, len): ([u8; 16], bool, u32) = decode(&header).map_err(reason)?;
    let len = len as usize;
    if len > AI_REQUEST_LIMIT || (!chat && len != 0) {
        return Err("Invalid AI request length".into());
    }
    if !chat {
        return Ok(AiCall::Models { endpoint });
    }
    let mut json = Vec::new();
    while json.len() < len {
        let chunk = timeout(
            REQUEST_IDLE_TIMEOUT,
            read_frame(recv, limit.min(len - json.len())),
        )
        .await
        .map_err(|_| "AI request stopped making progress")?
        .map_err(reason)?;
        if chunk.is_empty() {
            return Err("Empty request fragment".into());
        }
        json.extend(chunk);
    }
    Ok(AiCall::Chat { endpoint, json })
}

impl Agent {
    /// Install the local provider registry. An agent without providers can still consume.
    pub fn set_ai_host(&self, host: Arc<dyn AiHost>) -> Result<(), String> {
        self.inner
            .ai_host
            .set(host)
            .map_err(|_| "AI host already installed".into())
    }

    /// Calls a published endpoint via a new network-authenticated connection.
    pub async fn ai_call(
        &self,
        network: NetworkId,
        peer: EndpointId,
        call: AiCall,
    ) -> Result<AiReply, String> {
        let (keys, stop, mesh) = {
            if !self.plugins().airs {
                return Err("Airs is disabled on this device".into());
            }
            let networks = self.inner.networks.read().await;
            let handle = networks.get(&network).ok_or("Network is inactive")?;
            (
                handle.keys.clone(),
                handle.shutdown.clone(),
                handle.ai_mesh.clone(),
            )
        };
        if peer == self.endpoint_id() {
            return admitted(&self.inner, network, call).await;
        }
        let status = self.network_status(network).await.map_err(reason)?;
        if !status.peers.iter().any(|p| p.endpoint_id == peer) {
            return Err("Peer offline".into());
        }
        let limit = self.inner.limits.max_frame_len;
        // Only race transport setup. Once admitted, a generation is never replayed.
        let connect = async {
            let normal = async {
                self.endpoint()
                    .connect(peer, ai::ALPN)
                    .await
                    .map_err(reason)
            };
            if !mesh.has_path(peer) {
                return normal.await;
            }
            let routed = mesh.connect(peer);
            tokio::pin!(routed);
            tokio::select! {
                result = &mut routed => match result { Ok(c) => return Ok(c), Err(_) => return normal.await },
                _ = tokio::time::sleep(Duration::from_secs(2)) => {},
            }
            tokio::pin!(normal);
            tokio::select! {
                result = &mut routed => match result { Ok(c) => Ok(c), Err(_) => normal.await },
                result = &mut normal => match result { Ok(c) => Ok(c), Err(_) => routed.await },
            }
        };
        let conn = tokio::select! {
            _ = stop.wait() => return Err("Network was stopped".into()),
            result = timeout(CONNECT_TIMEOUT, connect) => result.map_err(|_| "AI connection timed out")?.map_err(|_| "Peer AI service unavailable")?,
        };
        let (mut send, mut recv) = conn.open_bi().await.map_err(reason)?;
        let mut limits = (*self.inner.limits).clone();
        limits.handshake_timeout = CONNECT_TIMEOUT;
        handshake::initiate(
            &conn,
            &mut send,
            &mut recv,
            self.endpoint_id(),
            &keys,
            &limits,
        )
        .await
        .map_err(reason)?;
        tokio::select! {
            _ = stop.wait() => return Err("Network was stopped".into()),
            result = timeout(MAX_CALL_TIME, write_request(&mut send, call, limit)) =>
                result.map_err(|_| "AI request timed out")??,
        }
        read_reply(conn, send, recv, stop, limit).await
    }
}

pub(super) async fn read_reply(
    conn: Connection,
    mut send: SendStream,
    mut recv: RecvStream,
    stop: super::shutdown::Shutdown,
    limit: usize,
) -> Result<AiReply, String> {
    let header = tokio::select! {
        _ = stop.wait() => return Err("Network was stopped".into()),
        result = timeout(Duration::from_secs(120), read_frame(&mut recv, 1024)) => result.map_err(|_| "Provider timed out")?.map_err(reason)?,
    };
    let (status, content_type): (u16, String) = decode(&header).map_err(reason)?;
    if status == 0 {
        return Err(content_type);
    }
    if !(100..600).contains(&status)
        || !matches!(
            content_type.as_str(),
            "application/json" | "text/event-stream"
        )
    {
        return Err("Invalid AI reply headers".into());
    }
    let (tx, body) = mpsc::channel(AI_QUEUE);
    tokio::spawn(async move {
        let copy = async {
            loop {
                let chunk = read_frame(&mut recv, limit).await.map_err(reason)?;
                if chunk.is_empty() {
                    break;
                }
                tx.send(Ok(Bytes::from(chunk)))
                    .await
                    .map_err(|_| "Client cancelled")?;
            }
            Ok::<_, String>(())
        };
        let result = tokio::select! {
            _ = tx.closed() => Ok(()),
            _ = stop.wait() => Err("Network was stopped".into()),
            result = timeout(MAX_CALL_TIME, copy) => result.unwrap_or_else(|_| Err("AI request timed out".into())),
        };
        if let Err(error) = result {
            let _ = tx.send(Err(error)).await;
        }
        let _ = send.finish();
        conn.close(0u32.into(), b"request ended");
    });
    Ok(AiReply {
        status,
        content_type,
        body,
    })
}

async fn admitted(inner: &Inner, network: NetworkId, call: AiCall) -> Result<AiReply, String> {
    if !inner.plugins().airs {
        return Err("Airs is disabled on this device".into());
    }
    let host = inner.ai_host.get().ok_or("No published endpoints")?;
    let profile = inner
        .storage
        .active_profile_key()
        .await
        .map_err(reason)?
        .public();
    if !host
        .published_for(profile, network)
        .iter()
        .any(|e| e.id == call.endpoint())
    {
        return Err("Endpoint is not published to this network".into());
    }
    host.call_for(profile, network, call).await
}

pub(super) async fn serve(
    inner: &Inner,
    conn: Connection,
    scope: Option<NetworkId>,
) -> Result<(), String> {
    let mut limits = (*inner.limits).clone();
    limits.handshake_timeout = CONNECT_TIMEOUT;
    let (mut send, mut recv) = timeout(limits.handshake_timeout, conn.accept_bi())
        .await
        .map_err(|_| "AI stream timed out")?
        .map_err(reason)?;
    let keys: std::collections::HashMap<_, _> = inner
        .networks
        .read()
        .await
        .iter()
        .filter(|(id, _)| scope.is_none_or(|scope| scope == **id))
        .map(|(id, h)| (*id, h.keys.clone()))
        .collect();
    let auth = handshake::respond(
        &conn,
        &mut send,
        &mut recv,
        inner.identity.endpoint_id(),
        &limits,
        |n| keys.get(&n).cloned(),
    )
    .await
    .map_err(reason)?;
    let stop = inner
        .networks
        .read()
        .await
        .get(&auth.network_id)
        .ok_or("Network inactive")?
        .shutdown
        .clone();
    let limit = limits.max_frame_len;
    let call = tokio::select! {
        _ = stop.wait() => return Ok(()),
        result = timeout(MAX_CALL_TIME, read_request(&mut recv, limit)) =>
            result.map_err(|_| "AI request timed out")??,
    };
    let transfer = async {
        send_reply(
            &mut send,
            admitted(inner, auth.network_id, call).await,
            limit,
        )
        .await
    };
    let mut cancel = [0; 1];
    tokio::select! {
        result = timeout(MAX_CALL_TIME, transfer) => result.map_err(|_| "AI call timed out")?,
        _ = stop.wait() => Ok(()),
        _ = recv.read(&mut cancel) => Ok(()),
    }
}

pub(super) async fn send_reply(
    send: &mut SendStream,
    result: Result<AiReply, String>,
    limit: usize,
) -> Result<(), String> {
    let mut reply = match result {
        Ok(reply) => reply,
        Err(error) => {
            let header =
                encode(&(0u16, error.chars().take(240).collect::<String>())).map_err(reason)?;
            write_frame(send, &header, 1024).await.map_err(reason)?;
            let _ = send.finish();
            let _ = send.stopped().await;
            return Ok(());
        }
    };
    let header = encode(&(reply.status, reply.content_type)).map_err(reason)?;
    write_frame(send, &header, 1024).await.map_err(reason)?;
    while let Some(chunk) = reply.body.recv().await {
        for part in chunk?.chunks(limit.clamp(1, FRAGMENT_SIZE)) {
            write_frame(send, part, limit).await.map_err(reason)?;
        }
    }
    write_frame(send, &[], limit).await.map_err(reason)?;
    send.finish().map_err(reason)?;
    let _ = send.stopped().await;
    Ok(())
}
