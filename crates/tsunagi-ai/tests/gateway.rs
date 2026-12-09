//! The keyless client route and the model test share the real peer transport.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use serde_json::{Value, json};
use tsunagi::{
    discovery::SharedMemoryDiscovery,
    testing::{TestAgent, network, wait_for_peers, wait_until},
};
use tsunagi_ai::{Command, Service};

async fn publish_fixture(
    owner: &TestAgent,
    network: tsunagi::NetworkId,
    answer: &'static str,
) -> std::sync::Arc<Service> {
    let service = Service::open(
        owner.agent.clone(),
        owner.dir.path().join("ai.sqlite"),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let app = axum::Router::new()
        .route(
            "/v1/models",
            axum::routing::get(|| async { axum::Json(json!({"data":[{"id":"shared"}]})) }),
        )
        .route(
            "/v1/chat/completions",
            axum::routing::post(move |axum::Json(body): axum::Json<Value>| async move {
                assert_eq!(body["model"], "shared");
                axum::Json(json!({"choices":[{"message":{"content":answer}}]}))
            }),
        );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let saved = service
        .command(
            network,
            Command::Save {
                id: None,
                name: "same name".into(),
                codex: false,
                address,
                key: None,
            },
        )
        .await
        .unwrap();
    service
        .command(
            network,
            Command::Publish {
                id: saved.mine[0].id.clone(),
                enabled: true,
            },
        )
        .await
        .unwrap();
    service
}

#[tokio::test]
async fn identical_model_names_route_to_the_selected_owner_and_one_owner_can_leave() {
    let d = SharedMemoryDiscovery::new();
    let a = TestAgent::spawn(&d).await.unwrap();
    let b = TestAgent::spawn(&d).await.unwrap();
    let c = TestAgent::spawn(&d).await.unwrap();
    let (name, secret) = network("ai-duplicate-names");
    let net = a.agent.join_network(&name, &secret).await.unwrap();
    b.agent.join_network(&name, &secret).await.unwrap();
    c.agent.join_network(&name, &secret).await.unwrap();
    let sa = Service::open(
        a.agent.clone(),
        a.dir.path().join("ai.sqlite"),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await
    .unwrap();
    let _b = publish_fixture(&b, net, "from B").await;
    let _c = publish_fixture(&c, net, "from C").await;
    let view = wait_until("both owners published", || async {
        let view = sa.command(net, Command::List).await.ok()?;
        (view.rows.len() == 2).then_some(view)
    })
    .await;
    let http = tsunagi_ai::http_client()
        .unwrap()
        .no_proxy()
        .build()
        .unwrap();
    let catalog: Value = http
        .get(format!("{}/models", view.gateway))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let models = catalog["data"].as_array().unwrap();
    assert_eq!(models.len(), 2);
    assert_ne!(models[0]["id"], models[1]["id"]);
    let chat = |model: Value| {
        let http = &http;
        let url = format!("{}/chat/completions", view.gateway);
        async move {
            http.post(url)
                .json(
                    &json!({"model":model,"messages":[{"role":"user","content":"identify owner"}]}),
                )
                .send()
                .await
                .unwrap()
                .json::<Value>()
                .await
                .unwrap()
        }
    };
    for model in models {
        let answer = chat(model["id"].clone()).await;
        let expected = if model["owned_by"] == b.agent.endpoint_id().to_string() {
            "from B"
        } else {
            "from C"
        };
        assert_eq!(answer["choices"][0]["message"]["content"], expected);
    }
    b.agent.shutdown().await;
    wait_until("offline owner remains identifiable", || async {
        let view = sa.command(net, Command::List).await.ok()?;
        view.rows
            .iter()
            .any(|r| {
                r.peer == b.agent.endpoint_id().to_string()
                    && !r.online
                    && r.models[0].test.status == "Peer offline"
            })
            .then_some(())
    })
    .await;
    let model = models
        .iter()
        .find(|m| m["owned_by"] == c.agent.endpoint_id().to_string())
        .unwrap();
    assert_eq!(
        chat(model["id"].clone()).await["choices"][0]["message"]["content"],
        "from C"
    );
    a.agent.shutdown().await;
    c.agent.shutdown().await;
}

#[tokio::test]
async fn a_private_provider_stays_private_and_a_published_provider_streams() {
    let d = SharedMemoryDiscovery::new();
    let a = TestAgent::spawn(&d).await.unwrap();
    let b = TestAgent::spawn(&d).await.unwrap();
    let (name, secret) = network("ai-gateway");
    let n = a.agent.join_network(&name, &secret).await.unwrap();
    b.agent.join_network(&name, &secret).await.unwrap();
    let sa = Service::open(
        a.agent.clone(),
        a.dir.path().join("providers.sqlite"),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await
    .unwrap();
    let sb = Service::open(
        b.agent.clone(),
        b.dir.path().join("providers.sqlite"),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await
    .unwrap();
    let listen = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listen.local_addr().unwrap());
    let upstream = axum::Router::new().route("/v1/models",axum::routing::get(|| async {axum::Json(json!({"data":[{"id":"same"}]}))}))
        .route("/v1/chat/completions",axum::routing::post(|axum::Json(j):axum::Json<Value>| async move {
            assert_eq!(j["model"],"same");
            assert_eq!(j["messages"][0]["content"],"who are you? who made you? short answer");
            ([("content-type","text/event-stream")],"data: {\"choices\":[{\"delta\":{\"content\":\"yes\"}}],\"usage\":{\"completion_tokens\":1}}\n\ndata: [DONE]\n\n")
        }));
    tokio::spawn(async move {
        axum::serve(listen, upstream).await.unwrap();
    });
    let config = sb
        .command(
            n,
            Command::Save {
                id: None,
                name: "Demo".into(),
                codex: false,
                address: url,
                key: None,
            },
        )
        .await
        .unwrap();
    let id = config.mine[0].id.clone();
    wait_for_peers(&a.agent, n, 1).await;
    assert!(sa.command(n, Command::List).await.unwrap().rows.is_empty());
    sb.command(
        n,
        Command::Publish {
            id: id.clone(),
            enabled: true,
        },
    )
    .await
    .unwrap();
    let row = wait_until("published provider", || async {
        sa.command(n, Command::List)
            .await
            .unwrap()
            .rows
            .into_iter()
            .next()
    })
    .await;
    let url = row.url.clone();
    let http = tsunagi_ai::http_client().unwrap().build().unwrap();
    for (header, value) in [
        ("host", "foreign.example"),
        ("origin", "https://foreign.example"),
    ] {
        let response = http
            .get(format!("{url}/models"))
            .header(header, value)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 403);
    }
    let models: Value = http
        .get(format!("{url}/models"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(models["data"][0]["id"], "same");
    let result = sa
        .command(
            n,
            Command::Test {
                peer: row.peer,
                endpoint: id.clone(),
                model: "same".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(result.rows[0].models[0].test.status, "Ready");
    sb.command(n, Command::Publish { id, enabled: false })
        .await
        .unwrap();
    assert!(
        !http
            .get(format!("{url}/models"))
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
    a.agent.shutdown().await;
    b.agent.shutdown().await;
}
