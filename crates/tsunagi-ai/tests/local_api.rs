//! Opt-in listener lifecycle, stable routes and owner authorization.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use serde_json::json;
use tsunagi::{discovery::SharedMemoryDiscovery, testing::TestAgent};
use tsunagi_ai::{Command, Service};

#[tokio::test]
async fn api_is_opt_in_stable_and_revocable() {
    let node = TestAgent::spawn(&SharedMemoryDiscovery::new())
        .await
        .unwrap();
    let port_probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bind = port_probe.local_addr().unwrap();
    drop(port_probe);
    let path = node.dir.path().join("ai.sqlite");
    let service = Service::open(node.agent.clone(), path.clone(), bind)
        .await
        .unwrap();
    // Neither opening the agent nor saving a provider may bind the client port.
    let probe = tokio::net::TcpListener::bind(bind).await.unwrap();
    drop(probe);
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", upstream.local_addr().unwrap());
    let router = axum::Router::new()
        .route(
            "/v1/models",
            axum::routing::get(|| async { axum::Json(json!({"data":[{"id":"model/name"}]})) }),
        )
        .route(
            "/v1/chat/completions",
            axum::routing::post(
                |axum::Json(value): axum::Json<serde_json::Value>| async move {
                    assert_eq!(value["model"], "model/name");
                    axum::Json(json!({"choices":[{"message":{"role":"assistant","content":"ok"}}]}))
                },
            ),
        );
    let upstream_task = tokio::spawn(async move { axum::serve(upstream, router).await.unwrap() });
    let save = |id, name: &str| Command::Save {
        id,
        name: name.into(),
        codex: false,
        cli: Default::default(),
        selection: None,
        address: address.clone(),
        key: None,
    };
    let view = service
        .scoped_command(None, save(None, "Llama Server"))
        .await
        .unwrap();
    let row = view.mine[0].clone();
    assert!(row.api_url.is_none());
    let probe = tokio::net::TcpListener::bind(bind).await.unwrap();
    drop(probe);
    let api = |enabled| Command::Api {
        peer: row.peer.clone(),
        endpoint: row.id.clone(),
        enabled,
    };
    let view = service.scoped_command(None, api(true)).await.unwrap();
    let url = view.mine[0].api_url.clone().unwrap();
    assert!(url.contains("/api/llama-server-"));
    assert!(url.len() < 90);
    let http = tsunagi_ai::http_client()
        .unwrap()
        .no_proxy()
        .build()
        .unwrap();
    let models: serde_json::Value = http
        .get(format!("{url}/models"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(models["data"][0]["id"], "model/name");
    let catalog: serde_json::Value = http
        .get(format!("{}/models", view.local_api.unwrap()))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let model = catalog["data"][0]["id"].as_str().unwrap();
    assert!(model.ends_with("/model/name"));
    assert!(
        http.post(format!("http://{bind}/api/v1/chat/completions"))
            .json(&json!({"model":model,"messages":[]}))
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
    assert_eq!(
        http.get(format!("{url}/models"))
            .header("Origin", "https://evil.example")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let renamed = service
        .scoped_command(None, save(Some(row.id.clone()), "Renamed"))
        .await
        .unwrap();
    assert_eq!(renamed.mine[0].api_url.as_ref(), Some(&url));
    service.scoped_command(None, api(false)).await.unwrap();
    let probe = tokio::net::TcpListener::bind(bind).await.unwrap();
    drop(probe);
    drop(service);
    let dir = node.stop().await;
    let agent = tsunagi::Agent::spawn(tsunagi::testing::local_config(dir.path()))
        .await
        .unwrap();
    let node = TestAgent { dir, agent };
    let service = Service::open(node.agent.clone(), path, bind).await.unwrap();
    let view = service.scoped_command(None, api(true)).await.unwrap();
    assert_eq!(view.mine[0].api_url.as_ref(), Some(&url));
    service
        .scoped_command(None, Command::Delete { id: row.id })
        .await
        .unwrap();
    assert!(
        !http
            .get(format!("{url}/models"))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
    );
    upstream_task.abort();
    node.agent.shutdown().await;
}

#[tokio::test]
async fn multiple_routes_keep_the_port_and_profile_switches_revoke_access() {
    use tsunagi::{identity::ProfileAction, testing::wait_until};
    let node = TestAgent::spawn(&SharedMemoryDiscovery::new())
        .await
        .unwrap();
    let path = node.dir.path().join("ai.sqlite");
    let service = Service::open(
        node.agent.clone(),
        path.clone(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await
    .unwrap();
    let save = |name: &str| Command::Save {
        id: None,
        name: name.into(),
        codex: false,
        cli: Default::default(),
        selection: None,
        address: "http://127.0.0.1:9".into(),
        key: None,
    };
    let first = service
        .scoped_command(None, save("First"))
        .await
        .unwrap()
        .mine[0]
        .clone();
    let second = service
        .scoped_command(None, save("Second"))
        .await
        .unwrap()
        .mine
        .into_iter()
        .find(|r| r.id != first.id)
        .unwrap();
    let api = |r: &tsunagi_ai::EndpointRow, enabled| Command::Api {
        peer: r.peer.clone(),
        endpoint: r.id.clone(),
        enabled,
    };
    let view = service
        .scoped_command(None, api(&first, true))
        .await
        .unwrap();
    let original = view.profile.clone();
    let url = view
        .mine
        .iter()
        .find(|r| r.id == first.id)
        .unwrap()
        .api_url
        .clone()
        .unwrap();
    let parsed = reqwest::Url::parse(&url).unwrap();
    let bind = format!("127.0.0.1:{}", parsed.port().unwrap());
    service
        .scoped_command(None, api(&second, true))
        .await
        .unwrap();
    service
        .scoped_command(None, api(&first, false))
        .await
        .unwrap();
    assert!(tokio::net::TcpListener::bind(&bind).await.is_err());
    service
        .scoped_command(None, api(&second, false))
        .await
        .unwrap();
    let occupied = tokio::net::TcpListener::bind(&bind).await.unwrap();
    assert!(
        service
            .scoped_command(None, api(&first, true))
            .await
            .err()
            .unwrap()
            .contains("Cannot start local API")
    );
    assert!(
        service
            .scoped_command(None, Command::List)
            .await
            .unwrap()
            .local_api
            .is_none()
    );
    drop(occupied);
    drop(service);
    let dir = node.stop().await;
    let agent = tsunagi::Agent::spawn(tsunagi::testing::local_config(dir.path()))
        .await
        .unwrap();
    let node = TestAgent { dir, agent };
    let service = Service::open(node.agent.clone(), path, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let view = service
        .scoped_command(None, api(&first, true))
        .await
        .unwrap();
    assert_eq!(
        view.mine
            .iter()
            .find(|r| r.id == first.id)
            .unwrap()
            .api_url
            .as_ref(),
        Some(&url)
    );
    let profiles = node
        .agent
        .change_profile(ProfileAction::Create("Other".into()))
        .await
        .unwrap();
    let other = profiles
        .entries
        .iter()
        .find(|p| p.name == "Other")
        .unwrap()
        .id;
    node.agent
        .change_profile(ProfileAction::Select(other))
        .await
        .unwrap();
    assert!(
        service
            .scoped_command(
                None,
                Command::ForProfile {
                    expected: original.clone(),
                    command: Box::new(api(&first, true))
                }
            )
            .await
            .is_err()
    );
    assert!(
        service
            .scoped_command(None, api(&first, true))
            .await
            .is_err()
    );
    wait_until("profile without grants closes listener", || async {
        tokio::net::TcpListener::bind(&bind).await.ok()
    })
    .await;
    node.agent
        .change_profile(ProfileAction::Select(original.parse().unwrap()))
        .await
        .unwrap();
    wait_until("profile restores its opted-in listener", || async {
        tokio::net::TcpStream::connect(&bind).await.ok()
    })
    .await;
    service
        .scoped_command(None, api(&first, false))
        .await
        .unwrap();
    node.agent.shutdown().await;
}
