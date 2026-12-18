#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn remembered_library_rejects_an_implicit_switch_and_corrupt_state() {
    let dir = tempfile::tempdir().unwrap();
    let pin = dir.path().join("library");
    let first = PHOTOS.resource([9; 32]);
    remember(&pin, first).await.unwrap();
    remember(&pin, first).await.unwrap();
    assert!(remember(&pin, PHOTOS.resource([8; 32])).await.is_err());
    assert_eq!(tokio::fs::read(&pin).await.unwrap(), first.id);
    tokio::fs::write(&pin, [9; 31]).await.unwrap();
    assert!(remember(&pin, first).await.is_err());
}

#[tokio::test]
async fn phone_keeps_its_loopback_socket_while_iroh_reconnects() {
    timeout(Duration::from_secs(16), async {
        let phone = local().await;
        let bind = |port| preview_endpoint(&[19; 32], port, iroh::RelayMode::Disabled);
        let host = bind(0).await.unwrap();
        let port = host
            .bound_sockets()
            .iter()
            .find(|a| a.is_ipv4())
            .unwrap()
            .port();
        let addr = EndpointAddr::new(host.id()).with_ip_addr(([127, 0, 0, 1], port).into());
        let proxy = Loopback::bind(0).await.unwrap();
        let local = proxy.0.local_addr().unwrap();
        assert!(local.ip().is_loopback());
        assert!(Loopback::bind(local.port()).await.is_err());
        let peer = phone.id();
        let (login, mut session) = watch::channel(None);
        let server = tokio::spawn(accept(
            host.clone(),
            peer,
            1,
            PHOTOS.resource([9; 32]),
            Zeroizing::new("one".into()),
        ));
        let dir = tempfile::tempdir().unwrap();
        let client = tokio::spawn(proxy.connect(phone, addr, dir.path().join("library.id"), login));
        session.changed().await.unwrap();
        assert!(
            session
                .borrow()
                .as_ref()
                .is_some_and(|s| s.as_str() == "one")
        );
        host.close().await;
        server.await.unwrap();
        drop(host);
        session.changed().await.unwrap();
        assert!(session.borrow().is_none());
        assert!(Loopback::bind(local.port()).await.is_err());
        let next = bind(port).await.unwrap();
        let server = tokio::spawn(accept(
            next,
            peer,
            1,
            PHOTOS.resource([9; 32]),
            Zeroizing::new("two".into()),
        ));
        session.changed().await.unwrap();
        assert!(
            session
                .borrow()
                .as_ref()
                .is_some_and(|s| s.as_str() == "two")
        );
        drop(session);
        client.await.unwrap();
        assert!(Loopback::bind(local.port()).await.is_ok());
        server.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn pinned_phone_reconnects_to_a_restarted_preview_without_a_new_address() {
    timeout(Duration::from_secs(12), async {
        let phone = local().await;
        let bind = |port| preview_endpoint(&[11; 32], port, iroh::RelayMode::Disabled);
        let host = bind(0).await.unwrap();
        let port = host
            .bound_sockets()
            .iter()
            .find(|a| a.is_ipv4())
            .unwrap()
            .port();
        let addr = host.addr().with_ip_addr(([127, 0, 0, 1], port).into());
        let task = tokio::spawn(accept(
            host.clone(),
            phone.id(),
            1,
            PHOTOS.resource([9; 32]),
            Zeroizing::new("first".into()),
        ));
        let (connection, resource, token) = authorize(&phone, addr.clone()).await.unwrap();
        assert_eq!(resource, PHOTOS.resource([9; 32]));
        assert!(token.as_str() == "first");
        host.close().await;
        task.await.unwrap();
        connection.closed().await;
        drop(host);
        let next = bind(port).await.unwrap();
        let task = tokio::spawn(accept(
            next,
            phone.id(),
            1,
            PHOTOS.resource([9; 32]),
            Zeroizing::new("next".into()),
        ));
        let (_, _, token) = authorize(&phone, addr).await.unwrap();
        assert!(token.as_str() == "next");
        task.abort();
    })
    .await
    .unwrap();
}

async fn local() -> Endpoint {
    Endpoint::builder(presets::Minimal)
        .alpns(vec![ALPN.to_vec()])
        .relay_mode(iroh::RelayMode::Disabled)
        .bind()
        .await
        .unwrap()
}

#[tokio::test]
async fn paired_requests_share_a_connection_and_an_unpaired_endpoint_gets_nothing() {
    timeout(Duration::from_secs(12), async {
        let (host, phone, stranger) = tokio::join!(local(), local(), local());
        let addr = host.addr().with_ip_addr(
            (
                [127, 0, 0, 1],
                host.bound_sockets()
                    .iter()
                    .find(|a| a.is_ipv4())
                    .unwrap()
                    .port(),
            )
                .into(),
        );
        let addr =
            serde_json::from_slice::<EndpointAddr>(&serde_json::to_vec(&addr).unwrap()).unwrap();
        let http = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = http.local_addr().unwrap().port();
        let task = tokio::spawn(accept(
            host,
            phone.id(),
            port,
            PHOTOS.resource([9; 32]),
            Zeroizing::new("one-session".into()),
        ));
        assert!(authorize(&stranger, addr.clone()).await.is_err());
        let (connection, resource, token) = authorize(&phone, addr).await.unwrap();
        assert_eq!(resource, PHOTOS.resource([9; 32]));
        assert_eq!(token.as_str(), "one-session");
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let local = listener.local_addr().unwrap();
        let tunnel = tokio::spawn(async move { forward(&listener, connection).await });
        for n in 1..=2 {
            let mut socket = TcpStream::connect(local).await.unwrap();
            socket.write_all(&[n; 4096]).await.unwrap();
            let (mut upstream, _) = http.accept().await.unwrap();
            let mut body = [0; 4096];
            upstream.read_exact(&mut body).await.unwrap();
            assert!(body.iter().all(|v| *v == n));
            upstream.write_all(b"ok").await.unwrap();
            assert_eq!(socket.read_u16().await.unwrap(), u16::from_be_bytes(*b"ok"));
        }
        tunnel.abort();
        task.abort();
    })
    .await
    .unwrap();
}
