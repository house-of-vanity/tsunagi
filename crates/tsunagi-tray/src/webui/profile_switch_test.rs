#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
use reqwest::{Client, StatusCode, header};
use serde_json::{Value, json};
use std::net::Ipv4Addr;
use tsunagi::{identity::ProfileAction, ipc};

async fn ready(client: &Client, path: &Path, previous: &str) -> (String, Value) {
    loop {
        let status = fs::read(path.join("status.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok());
        if let Some(Status::Ready(base)) = status
            && let Ok(resp) = client.get(format!("{base}/tsunagi/profile")).send().await
            && let Ok(info) = resp.json::<Value>().await
            && info["generation"].as_str().is_some_and(|g| g != previous)
        {
            return (base, info);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
#[ignore = "requires a packaged Open WebUI and tsng, see docs/testing.md"]
async fn running_webui_follows_the_real_agent_on_one_port() {
    let runtime = runtime::Runtime::installed(Path::new(
        &std::env::var_os("TSUNAGI_TEST_WEBUI_RUNTIME").unwrap(),
    ))
    .unwrap();
    let agent_bin = std::env::var_os("TSUNAGI_TEST_AGENT").unwrap();
    let root = tempfile::tempdir().unwrap();
    let socket = root.path().join("control.sock");
    let path = root.path().join("webui");
    fs::create_dir(&path).unwrap();
    let mut agent = tokio::process::Command::new(agent_bin)
        .args([
            "up",
            "--reach",
            "local",
            "--no-tun",
            "--bind",
            "127.0.0.1:0",
            "--no-dns",
            "-o",
            "wg:port=0",
            "-o",
            "tcp-tls:port=0",
            "-o",
            "vless-xhttp:port=0",
            "-o",
            "ss2022:port=0",
        ])
        .arg("--state-dir")
        .arg(root.path().join("state"))
        .arg("--cache-dir")
        .arg(root.path().join("cache"))
        .arg("--control-socket")
        .arg(&socket)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(420), async {
        let report = loop {
            if let Ok(r) = ipc::request_status(&socket).await {
                break r;
            }
            assert!(agent.try_wait().unwrap().is_none());
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        let first = ipc::profiles(&socket, ProfileAction::List)
            .await
            .unwrap()
            .active;
        let stop = path.join("stop");
        let scope = format!("profile.{first}");
        let worker = run(&path, &report.endpoint_id, &scope, &stop, &socket, runtime);
        let check = async {
            let http = tsunagi_ai::http_client()
                .unwrap()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();
            let mut generation = String::new();
            let mut entry = String::new();
            let mut origins = vec![];
            let mut first_token = String::new();
            for step in 0..3 {
                let start = std::time::Instant::now();
                match step {
                    1 => {
                        ipc::profiles(&socket, ProfileAction::Create("Second".into()))
                            .await
                            .unwrap();
                    }
                    2 => {
                        ipc::profiles(&socket, ProfileAction::Select(first))
                            .await
                            .unwrap();
                    }
                    _ => {}
                }
                let (base, info) = ready(&http, &path, &generation).await;
                let active = ipc::profiles(&socket, ProfileAction::List)
                    .await
                    .unwrap()
                    .active;
                assert!(exclusively_held(
                    &path.join(active.to_string()).join("owner.lock")
                ));
                eprintln!(
                    "WebUI step {step} ready in {:.1}s",
                    start.elapsed().as_secs_f32()
                );
                if step != 0 {
                    assert_eq!(base, entry);
                }
                entry = base;
                generation = info["generation"].as_str().unwrap().into();
                let origin = reqwest::Url::parse(info["origin"].as_str().unwrap()).unwrap();
                let host = origin.host_str().unwrap();
                let profile_http = tsunagi_ai::http_client()
                    .unwrap()
                    .no_proxy()
                    .resolve(host, (Ipv4Addr::LOCALHOST, origin.port().unwrap()).into())
                    .build()
                    .unwrap();
                assert_eq!(
                    http.get(&entry)
                        .header(header::ACCEPT, "text/html")
                        .send()
                        .await
                        .unwrap()
                        .headers()[header::LOCATION],
                    origin.as_str()
                );
                let signin = origin.join("/api/v1/auths/signin").unwrap();
                let account: Value = profile_http
                    .post(signin)
                    .json(&json!({"email":"admin@localhost","password":"admin"}))
                    .send()
                    .await
                    .unwrap()
                    .error_for_status()
                    .unwrap()
                    .json()
                    .await
                    .unwrap();
                let token = account["token"].as_str().unwrap();
                let auth = origin.join("/api/v1/auths/").unwrap();
                let login = profile_http
                    .get(auth.clone())
                    .bearer_auth(token)
                    .send()
                    .await
                    .unwrap();
                assert!(login.status().is_success());
                if step == 0 {
                    first_token = token.into();
                    profile_http
                        .post(origin.join("/api/v1/chats/new").unwrap())
                        .bearer_auth(token)
                        .json(&json!({"chat":{"title":"First profile conversation",
                            "history":{"messages":{}, "currentId":null}}}))
                        .send()
                        .await
                        .unwrap()
                        .error_for_status()
                        .unwrap();
                }
                let chats: Vec<Value> = profile_http
                    .get(origin.join("/api/v1/chats/list").unwrap())
                    .bearer_auth(token)
                    .send()
                    .await
                    .unwrap()
                    .error_for_status()
                    .unwrap()
                    .json()
                    .await
                    .unwrap();
                assert_eq!(
                    chats
                        .iter()
                        .any(|c| c["title"] == "First profile conversation"),
                    step != 1
                );
                if step == 1 {
                    assert_ne!(origins[0], host);
                    assert_eq!(
                        profile_http
                            .get(auth.clone())
                            .bearer_auth(&first_token)
                            .send()
                            .await
                            .unwrap()
                            .status(),
                        StatusCode::UNAUTHORIZED
                    );
                    assert_eq!(
                        http.post(format!("{entry}/api/chat/completions"))
                            .header(
                                header::HOST,
                                format!("{}:{}", origins[0], origin.port().unwrap())
                            )
                            .bearer_auth(&first_token)
                            .send()
                            .await
                            .unwrap()
                            .status(),
                        StatusCode::FORBIDDEN
                    );
                }
                if step == 2 {
                    assert_eq!(origins[0], host);
                    assert!(
                        profile_http
                            .get(auth)
                            .bearer_auth(&first_token)
                            .send()
                            .await
                            .unwrap()
                            .status()
                            .is_success()
                    );
                }
                origins.push(host.to_owned());
            }
            signal(stop.clone()).unwrap();
            Ok(())
        };
        tokio::try_join!(worker, check).unwrap();
    })
    .await
    .expect("profile switch deadline");
    agent.kill().await.unwrap();
}
