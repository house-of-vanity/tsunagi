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
    let release = std::sync::Arc::new(tokio::sync::Notify::new());
    let unblock = release.clone();
    let app = axum::Router::new()
        .route(
            "/release",
            axum::routing::post(move || async move {
                unblock.notify_one();
                axum::Json(true)
            }),
        )
        .route(
            "/v1/models",
            axum::routing::get(|| async { axum::Json(json!({"data":[{"id":"shared"}]})) }),
        )
        .route(
            "/v1/chat/completions",
            axum::routing::post(move |axum::Json(body): axum::Json<Value>| {
                fixture_reply(answer, body, release.clone())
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
                cli: Default::default(),
                selection: None,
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

async fn fixture_reply(
    answer: &str,
    body: Value,
    release: std::sync::Arc<tokio::sync::Notify>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    assert_eq!(body["model"], "shared");
    let messages = body["messages"].as_array().unwrap();
    let last = messages.last().unwrap();
    let prompt = last["content"].as_str().unwrap_or_default();
    if prompt.contains("rotate fixture") {
        return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let names = body["tools"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|tool| tool["function"]["name"].as_str());
    let tool = prompt
        .contains("client tool fixture")
        .then(|| {
            names
                .clone()
                .find(|name| name.ends_with("check_local_service"))
        })
        .flatten();
    let message = if let Some(name) = tool {
        let arguments = "{}";
        json!({"role":"assistant","tool_calls":[{"id":"call_fixture","index":0,"type":"function","function":{"name":name,"arguments":arguments}}]})
    } else {
        json!({"role":"assistant","content":answer})
    };
    if body["stream"] != true {
        return axum::Json(json!({"choices":[{"message":message}]})).into_response();
    }
    if answer == "replacement" && prompt.contains("stream fixture") {
        assert!(
            messages[0]["content"]
                .as_str()
                .unwrap()
                .starts_with("You are Airs")
        );
        assert_eq!(
            messages
                .iter()
                .filter(|m| m["content"] == "stream fixture")
                .count(),
            1
        );
        assert!(messages.iter().all(|m| m["content"] != "private "));
        assert_eq!(messages[1]["content"], "remember the blue notebook");
        assert_eq!(messages[2]["content"], "primary");
    }
    let paused = prompt.contains("stream fixture") && answer != "replacement";
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<String, std::convert::Infallible>>(4);
    tokio::spawn(async move {
        let chunks = if paused {
            vec![json!({"content":"private "}), json!({"content":"answer"})]
        } else {
            vec![message]
        };
        let reason = if chunks[0].get("tool_calls").is_some() {
            "tool_calls"
        } else {
            "stop"
        };
        for (index, delta) in chunks.into_iter().enumerate() {
            if paused && index == 1 {
                release.notified().await;
            }
            let chunk = json!({"choices":[{"index":0,"delta":delta,"finish_reason":null}]});
            if tx.send(Ok(format!("data: {chunk}\n\n"))).await.is_err() {
                return;
            }
        }
        let end = json!({"choices":[{"index":0,"delta":{},"finish_reason":reason}],"usage":{"prompt_tokens":12,"completion_tokens":3}});
        let _ = tx
            .send(Ok(format!("data: {end}\n\ndata: [DONE]\n\n")))
            .await;
    });
    (
        [("content-type", "text/event-stream")],
        axum::body::Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(rx)),
    )
        .into_response()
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
    for row in &view.rows {
        sa.command(
            net,
            Command::Api {
                peer: row.peer.clone(),
                endpoint: row.id.clone(),
                enabled: true,
            },
        )
        .await
        .unwrap();
    }
    let view = sa.command(net, Command::List).await.unwrap();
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
                cli: Default::default(),
                selection: None,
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
    let enabled = sa
        .command(
            n,
            Command::Api {
                peer: row.peer.clone(),
                endpoint: row.id.clone(),
                enabled: true,
            },
        )
        .await
        .unwrap();
    let url = enabled.rows[0].url.clone();
    let workspace = sa.scoped_command(None, Command::Workspace).await.unwrap();
    let key = workspace.workspace_key.as_ref().unwrap();
    assert!(workspace.mine.is_empty());
    assert_eq!(workspace.rows.len(), 1);
    assert!(workspace.rows[0].address.is_none());
    let http = tsunagi_ai::http_client().unwrap().build().unwrap();
    let catalog: Value = http
        .get(format!("{}/models", workspace.gateway))
        .bearer_auth(key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let alias = catalog["data"][0]["id"].as_str().unwrap();
    assert!(alias.ends_with("/same"));
    let ask = || {
        http.post(format!("{}/chat/completions", workspace.gateway))
        .bearer_auth(key).json(&json!({"model":alias,"messages":[{"role":"user","content":"who are you? who made you? short answer"}]}))
    };
    assert!(ask().send().await.unwrap().status().is_success());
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
    wait_until("withdrawn provider is no longer available", || async {
        sa.scoped_command(None, Command::List)
            .await
            .ok()?
            .rows
            .iter()
            .all(|r| !r.online)
            .then_some(())
    })
    .await;
    assert!(!ask().send().await.unwrap().status().is_success());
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

#[tokio::test]
async fn native_turn_survives_client_close_and_is_readable_as_portable_history() {
    let d = SharedMemoryDiscovery::new();
    let a = TestAgent::spawn(&d).await.unwrap();
    let (name, secret) = network("native-chat");
    let n = a.agent.join_network(&name, &secret).await.unwrap();
    let service = publish_fixture(&a, n, "native answer").await;
    let workspace = service
        .scoped_command(None, Command::Workspace)
        .await
        .unwrap();
    let client = tsunagi_ai::http_client()
        .unwrap()
        .no_proxy()
        .build()
        .unwrap();
    let key = workspace.workspace_key.unwrap();
    let api = |body: Value| {
        client
            .post(format!("{}/native", workspace.gateway))
            .bearer_auth(&key)
            .json(&body)
    };
    let chat = json!({"home":workspace.device,"id":"01010101010101010101010101010101"});
    let send = json!({"action":"send","chat":chat,"message":"02020202020202020202020202020202","text":"stream fixture",
        "model":format!("{}/{}/shared",workspace.device,workspace.mine[0].id)});
    assert!(
        api(send.clone())
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
    let page = json!({"action":"page","chat":chat});
    wait_until("partial answer available to another client", || async {
        let p: Value = api(page.clone()).send().await.ok()?.json().await.ok()?;
        (p["messages"][1]["content"] == "private ").then_some(())
    })
    .await;
    client
        .post(format!(
            "{}/release",
            workspace.mine[0].address.as_ref().unwrap()
        ))
        .send()
        .await
        .unwrap();
    wait_until("committed streamed answer", || async {
        let p: Value = api(page.clone()).send().await.ok()?.json().await.ok()?;
        (p["messages"][1]["content"] == "private answer" && p["busy"] == false).then_some(())
    })
    .await;
    assert!(api(send).send().await.unwrap().status().is_success());
    let p: Value = api(page).send().await.unwrap().json().await.unwrap();
    assert_eq!(p["messages"].as_array().unwrap().len(), 2);
    let inbox: Value = api(json!({"action":"inbox"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(inbox[0]["title"], "stream fixture");
    assert!(
        !api(json!({"action":"delete","chat":chat,"expected":1}))
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
    assert!(
        api(json!({"action":"delete","chat":chat,"expected":p["version"]}))
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
    assert_eq!(
        api(json!({"action":"inbox"}))
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap(),
        json!([])
    );
    a.agent.shutdown().await;
}

#[tokio::test]
async fn unavailable_cli_worker_is_restarted_by_the_serving_desktop() {
    use tsunagi_ai::{
        broker::{Job, Message, Outcome},
        codex_cli::CliKind,
    };
    let node = TestAgent::spawn(&SharedMemoryDiscovery::new())
        .await
        .unwrap();
    let service = Service::open(
        node.agent.clone(),
        node.dir.path().join("cli.sqlite"),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await
    .unwrap();
    let address = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stale = address.local_addr().unwrap().to_string();
    drop(address);
    service
        .scoped_command(
            None,
            Command::Save {
                id: None,
                name: "Claude".into(),
                codex: true,
                cli: CliKind::Claude,
                selection: Some("selected".into()),
                address: stale,
                key: Some("retired".into()),
            },
        )
        .await
        .unwrap();
    let worker = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let new_address = worker.local_addr().unwrap().to_string();
    let app = axum::Router::new().route(
        "/chat",
        axum::routing::post(|headers: axum::http::HeaderMap| async move {
            assert_eq!(headers["authorization"], "Bearer restarted");
            axum::Json(json!({"choices":[{"message":{"content":"restored"}}]}))
        }),
    );
    tokio::spawn(async move { axum::serve(worker, app).await.unwrap() });
    let handler = service.clone();
    let broker = tokio::spawn(async move {
        let (ticket, job) = wait_until("owner worker start", || async {
            serde_json::from_str::<Option<(u64, Job)>>(
                &handler
                    .worker_message(&serde_json::to_string(&Message::Poll).unwrap())
                    .unwrap(),
            )
            .unwrap()
        })
        .await;
        assert!(matches!(job, Job::Start{cli:CliKind::Claude,selection} if selection=="selected"));
        let message = Message::Complete {
            ticket,
            result: Ok(Outcome::Started {
                address: new_address,
                key: "restarted".into(),
            }),
        };
        handler
            .worker_message(&serde_json::to_string(&message).unwrap())
            .unwrap();
    });
    let view = service
        .scoped_command(None, Command::Workspace)
        .await
        .unwrap();
    let row = &view.mine[0];
    let model = format!("{}/{}/auto", row.peer, row.id);
    let reply: Value = tsunagi_ai::http_client()
        .unwrap()
        .no_proxy()
        .build()
        .unwrap()
        .post(format!("{}/chat/completions", view.gateway))
        .bearer_auth(view.workspace_key.unwrap())
        .json(&json!({"model":model,"messages":[{"role":"user","content":"hello"}]}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(reply["choices"][0]["message"]["content"], "restored");
    broker.await.unwrap();
    node.agent.shutdown().await;
}

#[tokio::test]
async fn switching_profile_isolates_endpoint_configuration_and_publication() {
    use tsunagi::identity::ProfileAction;
    let d = SharedMemoryDiscovery::new();
    let a = TestAgent::spawn(&d).await.unwrap();
    let (name, secret) = network("separate-endpoint-owners");
    let net = a.agent.join_network(&name, &secret).await.unwrap();
    let first = a.agent.profiles().await.unwrap().active;
    let service = publish_fixture(&a, net, "one").await;
    a.agent
        .change_profile(ProfileAction::Create("Work".into()))
        .await
        .unwrap();
    a.agent.join_network(&name, &secret).await.unwrap();
    let view = service.command(net, Command::List).await.unwrap();
    assert!(view.mine.is_empty() && view.rows.is_empty());
    a.agent
        .change_profile(ProfileAction::Select(first))
        .await
        .unwrap();
    assert_eq!(
        service
            .command(net, Command::List)
            .await
            .unwrap()
            .mine
            .len(),
        1
    );
    a.agent.shutdown().await;
}

#[tokio::test]
async fn paired_owner_can_manage_and_query_an_unpublished_service() {
    use tsunagi::identity::{GroupAction, ProfileAction};
    let d = SharedMemoryDiscovery::new();
    let a = TestAgent::spawn(&d).await.unwrap();
    let b = TestAgent::spawn(&d).await.unwrap();
    let (name, secret) = network("identity-ai");
    let n = a.agent.join_network(&name, &secret).await.unwrap();
    b.agent.join_network(&name, &secret).await.unwrap();
    let client = Service::open(
        a.agent.clone(),
        a.dir.path().join("ai.sqlite"),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await
    .unwrap();
    let server = publish_fixture(&b, n, "private answer").await;
    let id = server.command(n, Command::List).await.unwrap().mine[0]
        .id
        .clone();
    server
        .command(
            n,
            Command::Publish {
                id: id.clone(),
                enabled: false,
            },
        )
        .await
        .unwrap();
    let host = b.agent.endpoint_id();
    wait_for_peers(&a.agent, n, 1).await;
    a.agent
        .device_group(GroupAction::Invite(host))
        .await
        .unwrap();
    let invite = wait_until("pairing invitation", || async {
        b.agent
            .device_group(GroupAction::List)
            .await
            .ok()?
            .invites
            .into_iter()
            .find(|i| i.incoming)
    })
    .await;
    b.agent
        .device_group(GroupAction::Accept(a.agent.endpoint_id(), invite.nonce))
        .await
        .unwrap();
    let p = b.agent.profiles().await.unwrap().active;
    wait_until("profile signing key", || async {
        a.agent
            .profiles()
            .await
            .ok()?
            .entries
            .iter()
            .any(|e| e.id == p)
            .then_some(())
    })
    .await;
    a.agent
        .change_profile(ProfileAction::Select(p))
        .await
        .unwrap();
    wait_until("private catalog ready", || async {
        client
            .scoped_command(None, Command::List)
            .await
            .ok()?
            .mine
            .into_iter()
            .find(|r| r.id == id && r.online)
    })
    .await;
    let view = client
        .scoped_command(None, Command::Workspace)
        .await
        .unwrap();
    let http = tsunagi_ai::http_client()
        .unwrap()
        .no_proxy()
        .build()
        .unwrap();
    let url = format!("{}/models", view.gateway);
    assert_eq!(http.get(&url).send().await.unwrap().status(), 403);
    let key = view.workspace_key.unwrap();
    let models: Value = http
        .get(url)
        .bearer_auth(&key)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let model = &models["data"][0]["id"];
    let catalog = &models["data"][0]["tsunagi"];
    assert_eq!(catalog["owned"], true);
    assert_eq!(catalog["provider"], "http");
    assert_eq!(catalog["local"], false);
    assert_eq!(catalog["endpoint"], view.mine[0].name);
    let response: Value = http
        .post(format!("{}/chat/completions", view.gateway))
        .bearer_auth(&key)
        .json(&json!({"model":model,"messages":[{"role":"user","content":"hello"}]}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        response["choices"][0]["message"]["content"],
        "private answer"
    );
    // The writer is A and inference runs on B. A second client on B must see
    // the prefix before the fixture releases the rest of the answer.
    let remote = server
        .scoped_command(None, Command::Workspace)
        .await
        .unwrap();
    let chat = json!({"home":view.device,"id":"03030303030303030303030303030303"});
    let request = |body: Value| {
        http.post(format!("{}/native", view.gateway))
            .bearer_auth(&key)
            .json(&body)
    };
    let other = |body: Value| {
        http.post(format!("{}/native", remote.gateway))
            .bearer_auth(remote.workspace_key.as_ref().unwrap())
            .json(&body)
    };
    request(
        json!({"action":"send","chat":chat,"message":"04040404040404040404040404040404",
        "text":"stream fixture","model":model,"provider":"http"}),
    )
    .send()
    .await
    .unwrap()
    .error_for_status()
    .unwrap();
    let page = json!({"action":"page","chat":chat});
    wait_until("signed partial reply reaches paired client", || async {
        let data: Value = other(page.clone()).send().await.ok()?.json().await.ok()?;
        (data["messages"][1]["content"] == "private "
            && data["busy"] == true
            && data["messages"][1]["stats"]["first_text_ms"].is_u64())
        .then_some(())
    })
    .await;
    http.post(format!(
        "{}/release",
        remote.mine[0].address.as_ref().unwrap()
    ))
    .send()
    .await
    .unwrap();
    let version = wait_until("paired client sees finished reply", || async {
        let data: Value = other(page.clone()).send().await.ok()?.json().await.ok()?;
        (data["messages"][1]["content"] == "private answer" && data["busy"] == false)
            .then_some(())
            .filter(|_| {
                data["messages"][1]["stats"]["input_tokens"] == 12
                    && data["messages"][1]["stats"]["output_tokens"] == 3
            })
            .and_then(|_| data["version"].as_u64())
    })
    .await;
    let watch = json!({"action":"watch_screen","since":[0,0],"after":null});
    let initial: Value = other(watch.clone())
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let fold =
        json!({"chat":chat,"message":"04040404040404040404040404040404","block":1,"open":true});
    request(json!({"action":"set_fold","fold":fold}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let mut next = watch.clone();
    next["after"] = initial[1].clone();
    let live: Value = other(next).send().await.unwrap().json().await.unwrap();
    assert_eq!(live[2][0]["fold"], fold);
    let fresh: Value = other(watch).send().await.unwrap().json().await.unwrap();
    assert_eq!(fresh[2], json!([]));
    // The following conditional delete also checks that the click did not write the chat.
    other(json!({"action":"delete","chat":chat,"expected":version}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    wait_until(
        "paired deletion disappears from original client",
        || async {
            let rows: Value = request(json!({"action":"inbox"}))
                .send()
                .await
                .ok()?
                .json()
                .await
                .ok()?;
            (rows == json!([])).then_some(())
        },
    )
    .await;

    let edit = |c| Command::OnDevice {
        peer: host.to_string(),
        command: Box::new(c),
    };
    let row = &view.mine[0];
    let updated = client
        .scoped_command(
            None,
            edit(Command::Save {
                id: Some(id.clone()),
                name: "Studio".into(),
                codex: false,
                cli: Default::default(),
                selection: None,
                address: row.address.clone().unwrap(),
                key: None,
            }),
        )
        .await
        .unwrap();
    assert!(
        updated
            .mine
            .iter()
            .any(|r| r.id == id && r.name == "Studio")
    );
    assert!(
        client
            .scoped_command(None, edit(Command::Delete { id: id.clone() }))
            .await
            .unwrap()
            .mine
            .iter()
            .all(|r| r.id != id)
    );
    a.agent.shutdown().await;
    b.agent.shutdown().await;
}

#[tokio::test]
async fn metadata_probes_withdraw_and_restore_a_shared_endpoint_without_generation() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    };
    let discovery = SharedMemoryDiscovery::new();
    let owner = TestAgent::spawn(&discovery).await.unwrap();
    let peer = TestAgent::spawn(&discovery).await.unwrap();
    let (name, secret) = network("catalog-health");
    let n = owner.agent.join_network(&name, &secret).await.unwrap();
    peer.agent.join_network(&name, &secret).await.unwrap();
    let service = Service::open(
        owner.agent.clone(),
        owner.dir.path().join("providers.sqlite"),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let up = Arc::new(AtomicBool::new(true));
    let calls = Arc::new(AtomicUsize::new(0));
    let reads = Arc::new(AtomicUsize::new(0));
    let app = axum::Router::new()
        .route(
            "/v1/models",
            axum::routing::get({
                let up = up.clone();
                let reads = reads.clone();
                move || {
                    let ready = up.load(SeqCst);
                    reads.fetch_add(1, SeqCst);
                    async move {
                        (
                            if ready {
                                axum::http::StatusCode::OK
                            } else {
                                axum::http::StatusCode::SERVICE_UNAVAILABLE
                            },
                            axum::Json(json!({"data":[{"id":"shared"}]})),
                        )
                    }
                }
            }),
        )
        .route(
            "/v1/chat/completions",
            axum::routing::post({
                let calls = calls.clone();
                move || {
                    calls.fetch_add(1, SeqCst);
                    async { axum::Json(json!({"choices":[{"message":{"content":"ok"}}]})) }
                }
            }),
        );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let row = service
        .command(
            n,
            Command::Save {
                id: None,
                name: "Observed".into(),
                codex: false,
                cli: Default::default(),
                selection: None,
                address,
                key: None,
            },
        )
        .await
        .unwrap()
        .mine
        .remove(0);
    service
        .command(
            n,
            Command::Publish {
                id: row.id.clone(),
                enabled: true,
            },
        )
        .await
        .unwrap();
    let visible = |expected| {
        let agent = &peer.agent;
        let row = &row;
        async move {
            let peers = agent.network_status(n).await.ok()?.peers;
            peers
                .iter()
                .find(|p| {
                    p.endpoint_id.to_string() == row.peer
                        && p.ai_endpoints.iter().any(|e| hex::encode(e.id) == row.id) == expected
                })
                .map(|_| ())
        }
    };
    wait_until("first owner metadata probe", || async {
        (reads.load(SeqCst) > 0).then_some(())
    })
    .await;
    wait_until("available in peer announcement", || visible(true)).await;
    up.store(false, SeqCst);
    wait_until("unavailable endpoint withdrawn from connected peer", || {
        visible(false)
    })
    .await;
    up.store(true, SeqCst);
    wait_until("recovered endpoint reappears", || visible(true)).await;
    assert_eq!(calls.load(SeqCst), 0);
    service
        .command(
            n,
            Command::Test {
                peer: row.peer,
                endpoint: row.id,
                model: "shared".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(calls.load(SeqCst), 1);
    peer.agent.shutdown().await;
    owner.agent.shutdown().await;
}

#[tokio::test]
async fn native_chat_replaces_a_departed_peer_without_duplicating_a_partial_turn() {
    let discovery = SharedMemoryDiscovery::new();
    let client = TestAgent::spawn(&discovery).await.unwrap();
    let primary = TestAgent::spawn(&discovery).await.unwrap();
    let backup = TestAgent::spawn(&discovery).await.unwrap();
    let (name, secret) = network("native-failover");
    let n = client.agent.join_network(&name, &secret).await.unwrap();
    primary.agent.join_network(&name, &secret).await.unwrap();
    backup.agent.join_network(&name, &secret).await.unwrap();
    let client_service = Service::open(
        client.agent.clone(),
        client.dir.path().join("providers.sqlite"),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await
    .unwrap();
    let _primary_service = publish_fixture(&primary, n, "primary").await;
    let _backup_service = publish_fixture(&backup, n, "replacement").await;
    let view = wait_until("two shared endpoints", || async {
        let v = client_service
            .scoped_command(None, Command::Workspace)
            .await
            .ok()?;
        (v.rows.len() == 2).then_some(v)
    })
    .await;
    let http = tsunagi_ai::http_client()
        .unwrap()
        .no_proxy()
        .build()
        .unwrap();
    let api = |body: Value| {
        http.post(format!("{}/native", view.gateway))
            .bearer_auth(view.workspace_key.as_ref().unwrap())
            .json(&body)
    };
    let primary_row = view
        .rows
        .iter()
        .find(|r| r.peer == primary.agent.endpoint_id().to_string())
        .unwrap();
    let route = format!("{}/{}/shared", primary_row.peer, primary_row.id);
    let chat = json!({"home":view.device,"id":"03".repeat(16)});
    let page = json!({"action":"page","chat":chat});
    wait_until("both public model catalogs are confirmed", || async {
        let v: Value = api(json!({"action":"catalog"}))
            .send()
            .await
            .ok()?
            .json()
            .await
            .ok()?;
        (v.as_array()?.len() == 2).then_some(())
    })
    .await;
    api(json!({"action":"send","chat":chat,"message":"05".repeat(16),"text":"remember the blue notebook","model":route,"network":n,"provider":"http"})).send().await.unwrap().error_for_status().unwrap();
    wait_until("first turn is committed", || async {
        let p: Value = api(page.clone()).send().await.ok()?.json().await.ok()?;
        (p["busy"] == false && p["messages"][1]["content"] == "primary").then_some(())
    })
    .await;
    let send = json!({"action":"send","chat":chat,"message":"04".repeat(16),"text":"stream fixture","model":route,"network":n,"provider":"http"});
    api(send.clone())
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    wait_until("primary partial answer", || async {
        let p: Value = api(page.clone()).send().await.ok()?.json().await.ok()?;
        (p["messages"][3]["content"] == "private ").then_some(())
    })
    .await;
    primary.agent.shutdown().await;
    let p = wait_until("replacement completes same turn", || async {
        let p: Value = api(page.clone()).send().await.ok()?.json().await.ok()?;
        (p["messages"][3]["content"] == "replacement" && p["busy"] == false).then_some(p)
    })
    .await;
    assert_eq!(p["total"], 4);
    assert_eq!(p["messages"][2]["id"], send["message"]);
    let notice = p["messages"][3]["notice"].as_str().unwrap();
    assert!(notice.starts_with("Model changed · ") && notice.contains("→"));
    assert!(
        p["model"]
            .as_str()
            .unwrap()
            .starts_with(&backup.agent.endpoint_id().to_string())
    );
    api(send).send().await.unwrap().error_for_status().unwrap();
    client.agent.shutdown().await;
    backup.agent.shutdown().await;
}

#[tokio::test]
async fn a_private_turn_waits_for_an_owned_endpoint_and_can_be_stopped() {
    let discovery = SharedMemoryDiscovery::new();
    let client = TestAgent::spawn(&discovery).await.unwrap();
    let other = TestAgent::spawn(&discovery).await.unwrap();
    let (name, secret) = network("waiting-private-chat");
    let n = client.agent.join_network(&name, &secret).await.unwrap();
    other.agent.join_network(&name, &secret).await.unwrap();
    let shared = publish_fixture(&other, n, "private fallback").await;
    let service = Service::open(
        client.agent.clone(),
        client.dir.path().join("providers.sqlite"),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await
    .unwrap();
    let view = service
        .scoped_command(None, Command::Workspace)
        .await
        .unwrap();
    let http = tsunagi_ai::http_client()
        .unwrap()
        .no_proxy()
        .build()
        .unwrap();
    let api = |body: Value| {
        http.post(format!("{}/native", view.gateway))
            .bearer_auth(view.workspace_key.as_ref().unwrap())
            .json(&body)
    };
    wait_until("another identity is offering a shared model", || async {
        let rows: Value = api(json!({"action":"catalog"}))
            .send()
            .await
            .ok()?
            .json()
            .await
            .ok()?;
        (rows.as_array()?.len() == 1).then_some(())
    })
    .await;
    let unavailable = format!("{}/{}/shared", view.device, "18".repeat(16));
    let chat = json!({"home":view.device,"id":"11".repeat(16)});
    let page = json!({"action":"page","chat":chat});
    let send = |id: &str| json!({"action":"send","chat":chat,"message":id.repeat(16),"model":unavailable,"provider":"http","text":"private history"});
    api(send("12"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let token = wait_until(
        "private turn waits instead of using a shared model",
        || async {
            let p: Value = api(page.clone()).send().await.ok()?.json().await.ok()?;
            (p["waiting"] == true).then(|| p["token"].clone())
        },
    )
    .await;
    api(json!({"action":"stop","chat":chat,"token":token}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let second = send("13");
    api(second.clone())
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    wait_until("second private turn is queued", || async {
        let p: Value = api(page.clone()).send().await.ok()?.json().await.ok()?;
        (p["waiting"] == true && p["total"] == 4).then_some(())
    })
    .await;
    // Register the fixture's HTTP server as an explicitly profile-owned endpoint.
    let address = shared
        .command(n, Command::List)
        .await
        .unwrap()
        .mine
        .remove(0)
        .address
        .unwrap();
    service
        .scoped_command(
            None,
            Command::Save {
                id: None,
                name: "owned".into(),
                codex: false,
                cli: Default::default(),
                selection: None,
                address,
                key: None,
            },
        )
        .await
        .unwrap();
    let done = wait_until("the pending request resumes", || async {
        let p: Value = api(page.clone()).send().await.ok()?.json().await.ok()?;
        (p["busy"] == false && p["messages"][3]["content"] == "private fallback").then_some(p)
    })
    .await;
    assert_eq!(done["total"], 4);
    assert_eq!(done["messages"][1]["content"], "");
    assert_eq!(done["messages"][2]["id"], second["message"]);
    assert!(done["model"].as_str().unwrap().starts_with(&view.device));
    other.agent.shutdown().await;
    client.agent.shutdown().await;
}
