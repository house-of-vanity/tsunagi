//! An opt-in two-device preview of the photo transport. Pairing pins the
//! two public keys out of band. The only possible target is this supervisor's
//! Immich port on loopback. Neither HTTP nor a session is exposed on the LAN.
use iroh::{
    Endpoint, EndpointAddr, EndpointId,
    endpoint::{Connection, presets},
};
use std::{
    io,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinSet,
    time::timeout,
};
use tsunagi::mesh::{Plugin, Resource, Role, Selection};
use zeroize::Zeroizing;
// v2 prefixes the login response with the library identifier. Never downgrade
// a client to a protocol that cannot check its existing library binding.
const ALPN: &[u8] = b"tsunagi/renshi-preview/2";
const PHOTOS: Plugin = Plugin("renshi");
const CONNECT: Duration = Duration::from_secs(12);
const MAX_TOKEN: usize = 8192;
const MAX_STREAMS: usize = 48;
type Key = Zeroizing<String>;

async fn preview_endpoint(
    key: &[u8; 32],
    port: u16,
    relay: iroh::RelayMode,
) -> io::Result<Endpoint> {
    Endpoint::builder(presets::Minimal)
        .secret_key(iroh::SecretKey::from_bytes(key))
        .alpns(vec![ALPN.to_vec()])
        .relay_mode(relay)
        .bind_addr((Ipv4Addr::UNSPECIFIED, port))
        .map_err(io::Error::other)?
        .bind()
        .await
        .map_err(io::Error::other)
}

/// Reuse the profile's pinned identity and LAN port. The local Immich
/// process still uses a fresh loopback port and login on each startup.
pub async fn serve(identity: Zeroizing<[u8; 32]>, library: [u8; 32], port: u16, token: String) {
    let token = Zeroizing::new(token);
    let Some(peer) = std::env::var("RENSHI_PREVIEW_PEER")
        .ok()
        .and_then(|v| v.parse::<EndpointId>().ok())
    else {
        return;
    };
    let Some(file) = std::env::var_os("RENSHI_PREVIEW_FILE") else {
        return;
    };
    if token.is_empty() || token.len() > MAX_TOKEN {
        return;
    }
    let host = match preview_endpoint(&identity, 28164, iroh::RelayMode::Default).await {
        Ok(host) => host,
        Err(_) => {
            let Ok(host) = preview_endpoint(&identity, 0, iroh::RelayMode::Default).await else {
                return;
            };
            host
        }
    };
    let _ = timeout(Duration::from_secs(6), host.online()).await;
    let Ok(data) = serde_json::to_vec(&host.addr()) else {
        return;
    };
    if tokio::fs::write(file, data).await.is_ok() {
        accept(host, peer, port, PHOTOS.resource(library), token).await;
    }
}

async fn accept(host: Endpoint, peer: EndpointId, port: u16, library: Resource, key: Key) {
    let token = Arc::new(key);
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            _=tasks.join_next(),if !tasks.is_empty()=>{},
            next=host.accept()=>{
                let Some(next)=next else {break};
                if tasks.len()>=8 {next.refuse();continue;}
                let token=token.clone();
                tasks.spawn(async move {
                    let Ok(Ok(conn))=timeout(CONNECT, async {next.await}).await else {return};
                    if conn.remote_id()!=peer {conn.close(1u8.into(),b"unpaired");return}
                    let mut streams=JoinSet::new();
                    loop {
                        tokio::select! {
                            _=streams.join_next(), if !streams.is_empty()=>{},
                            stream=conn.accept_bi(),if streams.len()<MAX_STREAMS=>{
                                let Ok((mut send,mut recv))=stream else {break};
                                let token=token.clone();
                                streams.spawn(async move {
                                    let mut kind = [0];
                                    if !matches!(timeout(CONNECT,recv.read_exact(&mut kind)).await, Ok(Ok(_))) {return}
                                    match kind[0] {
                                        0 => {
                                            if send.write_all(&library.id).await.is_err() {return}
                                            let _=send.write_all(token.as_bytes()).await;
                                            let _=send.finish();
                                        }
                                        1 => {
                                            let Ok(mut api)=TcpStream::connect((Ipv4Addr::LOCALHOST,port)).await else {return};
                                            let mut pair=tokio::io::join(recv,send);
                                            let _=tokio::io::copy_bidirectional(&mut api,&mut pair).await;
                                        }
                                        _=>{}
                                    }
                                });
                            }
                        }
                    }
                });
            }
        }
    }
}

async fn authorize(
    phone: &Endpoint,
    addr: EndpointAddr,
) -> io::Result<(Connection, Resource, Key)> {
    let conn = phone.connect(addr, ALPN).await.map_err(io::Error::other)?;
    let (mut send, mut recv) = conn.open_bi().await.map_err(io::Error::other)?;
    send.write_all(&[0]).await.map_err(io::Error::other)?;
    send.finish().map_err(io::Error::other)?;
    let mut id = [0; 32];
    recv.read_exact(&mut id).await.map_err(io::Error::other)?;
    let body = recv
        .read_to_end(MAX_TOKEN)
        .await
        .map_err(io::Error::other)?;
    let token = Zeroizing::new(String::from_utf8(body).map_err(|_| io::ErrorKind::InvalidData)?);
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok((conn, PHOTOS.resource(id), token))
}

// Called only after mutual Iroh authentication against the configured peer.
// The path is fixed by the local app and is never derived from an offer.
async fn remember(path: &Path, library: Resource) -> io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let saved = match tokio::fs::File::open(path).await {
        Ok(mut file) => {
            if file.metadata().await?.len() != 32 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut id = [0; 32];
            file.read_exact(&mut id).await?;
            Some(PHOTOS.resource(id))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    if PHOTOS.select(saved, [Role::Server(library)]) != Selection::Selected(library) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if saved.is_none() {
        let mut file = tokio::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)
            .await?;
        file.write_all(&library.id).await?;
        file.sync_all().await?;
    }
    Ok(())
}

async fn forward(listener: &TcpListener, conn: Connection) {
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            _=conn.closed()=>return,
            _=streams.join_next(), if !streams.is_empty()=>{},
            incoming=listener.accept(),if streams.len()<MAX_STREAMS=>{
                let Ok((mut app,_))=incoming else {return};
                let conn=conn.clone();
                streams.spawn(async move {
                    let Ok(Ok((mut send,recv)))=timeout(CONNECT, conn.open_bi()).await else {return};
                    if send.write_all(&[1]).await.is_err(){return}
                    let mut stream=tokio::io::join(recv,send);
                    let _=tokio::io::copy_bidirectional(&mut app,&mut stream).await;
                });
            }
        }
    }
}

/// Reserve the companion socket before Android brings up the VPN.
/// Only an authenticated Iroh connection may forward requests.
pub struct Loopback(TcpListener);

impl Loopback {
    /// An external address must never be selectable for this listener.
    pub async fn bind(port: u16) -> io::Result<Self> {
        TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .await
            .map(Self)
    }

    /// Retain the socket while offline. Android can deny creation of a new
    /// socket on the physical network once the separate VPN app is active.
    pub async fn connect(
        self,
        phone: Endpoint,
        addr: EndpointAddr,
        binding: PathBuf,
        session: watch::Sender<Option<Arc<Zeroizing<String>>>>,
    ) {
        while !session.is_closed() {
            let result = tokio::select! {
                _ = session.closed() => return,
                result = timeout(CONNECT, authorize(&phone, addr.clone())) => result,
            };
            if let Ok(Ok((conn, library, key))) = result
                && remember(&binding, library).await.is_ok()
            {
                session.send_replace(Some(Arc::new(key)));
                tokio::select! { _=session.closed()=>return, _=forward(&self.0,conn)=>{} }
                session.send_replace(None);
            }
            tokio::select! {
                _ = session.closed() => return,
                _ = tokio::time::sleep(Duration::from_secs(2)) => {},
            }
        }
    }
}
#[cfg(test)]
mod tests;
