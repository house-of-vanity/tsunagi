#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn switching_workers_keeps_the_port_and_disconnects_old_streams() {
    tokio::time::timeout(Duration::from_secs(10), switch_workers())
        .await
        .expect("switch and disconnect deadline");
}

async fn switch_workers() {
    let tmp = tempfile::tempdir().unwrap();
    let browser = Browser::listen(tmp.path()).await.unwrap();
    let port = browser.port;
    let connect = || TcpStream::connect((Ipv4Addr::LOCALHOST, port));
    let mut waiting = connect().await.unwrap();
    waiting.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
    let mut response = String::new();
    waiting.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 503"));
    let first = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    browser.route(Some(first.local_addr().unwrap().port()));
    let mut tab = connect().await.unwrap();
    let (mut worker, _) = first.accept().await.unwrap();
    worker.write_all(b"A").await.unwrap();
    assert_eq!(tab.read_u8().await.unwrap(), b'A');
    browser.route(None);
    assert!(tab.read_u8().await.is_err());
    assert!(worker.read_u8().await.is_err());
    let second = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    browser.route(Some(second.local_addr().unwrap().port()));
    let mut tab = connect().await.unwrap();
    let (mut worker, _) = second.accept().await.unwrap();
    worker.write_all(b"B").await.unwrap();
    assert_eq!(tab.read_u8().await.unwrap(), b'B');
    drop(browser);
    tokio::task::yield_now().await;
    assert_eq!(Browser::listen(tmp.path()).await.unwrap().port, port);
}
