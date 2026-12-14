use super::*;
use crate::agent::ai::{read_reply, send_reply};
use crate::ai::{AiReply, PRIVATE_ALPN};

impl Agent {
    async fn private_proof(
        &self,
        conn: &Connection,
        send: &mut SendStream,
        recv: &mut RecvStream,
        profile: EndpointId,
        head: Hash,
    ) -> Result<()> {
        let peer = conn.remote_id();
        if self.ai_group_head(peer).await? != head {
            return Err(reject("Paired devices have different rosters"));
        }
        let key = self.inner.storage.active_profile_key().await?;
        if key.public() != profile {
            return Err(reject("Profile is inactive"));
        }
        let mut binding = [0u8; 32];
        conn.export_keying_material(&mut binding, PRIVATE_ALPN, profile.as_bytes())
            .map_err(|_| reject("Missing profile channel binding"))?;
        let message = |device| bytes(&(PRIVATE_ALPN, binding, head, profile, device));
        write(send, &key.sign(&message(self.endpoint_id())?), 1024).await?;
        let sig: Signature = read(recv, 1024, 256).await?;
        profile
            .verify(&message(peer)?, &sig)
            .map_err(|_| reject("Peer is using another profile"))?;
        self.inner
            .group
            .live_profiles
            .lock()
            .await
            .insert(peer, (profile, std::time::Instant::now()));
        Ok(())
    }
    async fn open_private(
        &self,
        peer: EndpointId,
        p: EndpointId,
        head: Hash,
    ) -> Result<(Connection, SendStream, RecvStream)> {
        let conn = self
            .endpoint()
            .connect(self.group_address(peer).await, PRIVATE_ALPN)
            .await
            .map_err(|_| reject("Profile device unavailable"))?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|_| reject("Cannot open profile stream"))?;
        self.private_proof(&conn, &mut send, &mut recv, p, head)
            .await?;
        Ok((conn, send, recv))
    }
    pub(super) async fn private_object_rpc(
        &self,
        peer: EndpointId,
        p: EndpointId,
        head: Hash,
        q: ObjectRequest,
    ) -> Result<Reply> {
        tokio::time::timeout(EXCHANGE, async {
            let (_conn, mut send, mut recv) = self.open_private(peer, p, head).await?;
            let limit = self.inner.limits.max_frame_len;
            write(&mut send, &PrivateRequest::Object(q), limit).await?;
            send.finish()
                .map_err(|_| reject("Cannot finish profile write"))?;
            match read(&mut recv, limit, GROUP_BUNDLE_LIMIT).await? {
                Reply::Error(e) => Err(reject(&e)),
                reply => Ok(reply),
            }
        })
        .await
        .map_err(|_| reject("Profile sync timed out"))?
    }
    /// Run an owner operation at another device of the active identity.
    pub async fn profile_ai_call(
        &self,
        p: EndpointId,
        peer: EndpointId,
        request: String,
    ) -> std::result::Result<AiReply, String> {
        let head = self.ai_group_head(peer).await.map_err(|e| e.to_string())?;
        let (conn, mut send, recv) =
            tokio::time::timeout(EXCHANGE, self.open_private(peer, p, head))
                .await
                .map_err(|_| "Device timed out")?
                .map_err(|e| e.to_string())?;
        let limit = self.inner.limits.max_frame_len;
        tokio::time::timeout(
            EXCHANGE,
            write(&mut send, &PrivateRequest::Service(request), limit),
        )
        .await
        .map_err(|_| "Device request timed out")?
        .map_err(|e| e.to_string())?;
        read_reply(conn, send, recv, self.inner.shutdown.clone(), limit).await
    }
}

pub(in crate::agent) fn accept_private(inner: &Arc<Inner>, conn: Connection) {
    let Ok(permit) = inner.ai_permits.clone().try_acquire_owned() else {
        return;
    };
    let agent = Agent {
        inner: inner.clone(),
    };
    tokio::spawn(async move {
        let _permit = permit;
        let run = async {
            let peer = conn.remote_id();
            let limit = agent.inner.limits.max_frame_len;
            let (mut send, mut recv, p, head, q) = tokio::time::timeout(EXCHANGE, async {
                let head = agent.ai_group_head(peer).await?;
                let p = agent.profiles().await?.active;
                let (mut s, mut r) = conn
                    .accept_bi()
                    .await
                    .map_err(|_| reject("Missing profile stream"))?;
                agent.private_proof(&conn, &mut s, &mut r, p, head).await?;
                let q = read(&mut r, limit, GROUP_BUNDLE_LIMIT).await?;
                Ok::<_, crate::Error>((s, r, p, head, q))
            })
            .await
            .map_err(|_| reject("Profile request timed out"))??;
            if agent.ai_group_head(peer).await? != head || agent.profiles().await?.active != p {
                return Err(reject("Profile or group changed"));
            }
            match q {
                PrivateRequest::Object(q) => {
                    if matches!(&q,ObjectRequest::Push(row) if row.id.home!=peer) {
                        return Err(reject("Unexpected AI writer"));
                    }
                    if matches!(&q,ObjectRequest::Write(id,..) if id.kind==crate::ai::ObjectKind::Endpoint)
                    {
                        return Err(reject(
                            "Use endpoint management to change provider settings",
                        ));
                    }
                    let edited = matches!(q, ObjectRequest::Write(..));
                    let reply = agent
                        .local_object_request(p, q)
                        .await
                        .unwrap_or_else(|e| Reply::Error(e.to_string()));
                    if edited && let Reply::Object(row) = &reply {
                        agent.push_ai_revision(row).await;
                    }
                    write(&mut send, &reply, limit).await?;
                    send.finish()
                        .map_err(|_| reject("Cannot finish profile reply"))?;
                    let _ = send.stopped().await;
                }
                PrivateRequest::Service(cmd) => {
                    let host = agent
                        .inner
                        .ai_host
                        .get()
                        .ok_or_else(|| reject("No AI service"))?;
                    let mut byte = [0];
                    tokio::select! {
                        _=async {
                            loop {
                                tokio::time::sleep(Duration::from_secs(1)).await;
                                if agent.ai_group_head(peer).await.ok() != Some(head) ||
                                   !agent.profiles().await.is_ok_and(|v|v.active==p) {break;}
                            }
                        }=>{},
                        _=recv.read(&mut byte)=>{},
                        r=async{send_reply(&mut send,host.profile_call(p,cmd).await,limit).await}=>r.map_err(|e|reject(&e))?,
                    }
                }
            }
            Ok::<_, crate::Error>(())
        };
        tokio::select! {_=agent.inner.shutdown.wait()=>{},_=tokio::time::timeout(Duration::from_secs(1800),run)=>{}}
    });
}
