//! Open the production chat against an isolated, temporary loopback agent.
//! Usage: chat_demo <binary directory> [--window | --smoke] [codex executable] [claude executable]
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt},
    process::Command,
};
use tsunagi_ai::codex_cli::CliKind;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
fn process(path: &Path) -> Command {
    let mut cmd = Command::new(path);
    #[cfg(windows)]
    cmd.creation_flags(0x08000000);
    cmd.kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}
async fn ai(socket: &Path, cmd: tsunagi_ai::Command) -> Result<tsunagi_ai::Snapshot> {
    let reply = tsunagi::ipc::ai(socket, "profile", serde_json::to_string(&cmd)?).await?;
    Ok(serde_json::from_str(&reply)?)
}
fn sample_drawing() -> Value {
    let mut shapes = Vec::new();
    for (y, left, right, color) in [
        (25, "Арасияма", "Река Кацура", "#628ff5"),
        (91, "Фусими Инари", "Гион", "#72b282"),
    ] {
        shapes.push(json!({"type":"text","x":0,"y":y-8,"text":if y==25{"День 1"}else{"День 2"}}));
        shapes.push(
            json!({"type":"polyline","points":[[96,y],[170,y],[185,y-8],[287,y-8]],"color":color}),
        );
        for (x, level, label) in [(96, y, left), (287, y - 8, right)] {
            shapes.push(json!({"type":"ellipse","x":x-5,"y":level-5,"w":10,"h":10,"color":color,"fill":color}));
            shapes.push(json!({"type":"text","x":x-25,"y":level+8,"text":label}));
        }
    }
    json!({"width":370,"height":135,"alt":"Два дня в Киото","shapes":shapes})
}
async fn demo_provider(socket: &Path) -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = format!("http://{}", listener.local_addr()?);
    let app = axum::Router::new()
        .route("/v1/models", axum::routing::get(|| async {
            axum::Json(json!({"data":[{"id":"demo"}]}))
        }))
        .route("/v1/chat/completions", axum::routing::post(|| async {
            axum::Json(json!({"choices":[{"message":{"role":"assistant","content":"**Локальное демо Airs**\n\n1. Сообщение доставлено в чат.\n2. Ответ получен от тестового эндпоинта.\n\n```rust\nlet online = true;\n```"}}]}))
        }));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    ai(
        socket,
        tsunagi_ai::Command::Save {
            id: None,
            name: "Local demo".into(),
            codex: false,
            cli: Default::default(),
            selection: None,
            address,
            key: None,
        },
    )
    .await?;
    Ok(())
}

async fn seed(view: &tsunagi_ai::Snapshot, model: &str, provider: &str) -> Result<()> {
    let http = tsunagi_ai::http_client()?.no_proxy().build()?;
    for (title, count, time) in [("Два дня в Киото", 2, 200), ("Проверка прокрутки", 64, 1)]
    {
        let mut history = json!({"messages":{},"currentId":null});
        for i in 0..count {
            let mid = hex::encode(rand::random::<[u8; 16]>());
            let parent = history["currentId"].clone();
            let text = if count == 2 {
                if i == 0 {
                    "Покажи маршрут на два дня.".to_string()
                } else {
                    format!(
                        "Я бы разделил прогулки так.\n\n```tsunagi-draw\n{}\n```",
                        sample_drawing()
                    )
                }
            } else {
                format!(
                    "{} {}",
                    if i % 2 == 0 {
                        "Вопрос"
                    } else {
                        "Ответ"
                    },
                    i / 2 + 1
                )
            };
            if let Some(parent) = parent.as_str() {
                history["messages"][parent]["childrenIds"] = json!([mid]);
            }
            history["messages"][&mid] = json!({"id":mid,"parentId":parent,"childrenIds":[],"content":text,
                "role":if i%2==0{"user"}else{"assistant"},"model":model,"provider":provider,"timestamp":time+i,"done":true});
            history["currentId"] = json!(mid);
        }
        let doc = json!({"conversation":{"title":title,"history":history,"models":[model]},"run":null,"route":{"selected":model,"active":model}});
        http.post(format!("{}/chats",view.gateway)).bearer_auth(view.workspace_key.as_ref().ok_or("Missing workspace key")?)
            .json(&json!({"action":"save","home":view.device,"id":hex::encode(rand::random::<[u8;16]>()),"expected":0,"chat":doc})).send().await?.error_for_status()?;
    }
    Ok(())
}
#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let bin = PathBuf::from(
        args.next()
            .ok_or("Pass the directory containing the built binaries")?,
    )
    .canonicalize()?;
    let args: Vec<_> = args.collect();
    let window = args.iter().any(|a| a == "--window");
    let smoke = args.iter().any(|a| a == "--smoke");
    let commands = args.iter().filter(|a| *a != "--window" && *a != "--smoke");
    let exe = |name: &str| bin.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    let tray = exe("tsunagi-tray");
    let temp = tempfile::Builder::new()
        .prefix("tsunagi-chat-demo-")
        .tempdir()?;
    let root = temp.path();
    let socket = root.join("control.sock");
    let mut agent = process(&exe("tsng"))
        .current_dir(root)
        .args([
            "up",
            "--reach",
            "local",
            "--no-tun",
            "--no-dns",
            "--bind",
            "127.0.0.1:0",
            "--ai-bind",
            "127.0.0.1:0",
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
        .arg(root.join("state"))
        .arg("--cache-dir")
        .arg(root.join("cache"))
        .arg("--control-socket")
        .arg(&socket)
        .spawn()?;
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if ai(&socket, tsunagi_ai::Command::Workspace).await.is_ok() {
                return Ok::<_, Box<dyn std::error::Error>>(());
            }
            if let Some(code) = agent.try_wait()? {
                return Err(format!("Demo agent exited: {code}").into());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .map_err(|_| "Temporary agent did not open its control socket")??;
    let first = tsunagi::ipc::profiles(&socket, tsunagi::identity::ProfileAction::List)
        .await?
        .active;
    tsunagi::ipc::profiles(
        &socket,
        tsunagi::identity::ProfileAction::Create("Личный".into()),
    )
    .await?;
    tsunagi::ipc::profiles(&socket, tsunagi::identity::ProfileAction::Select(first)).await?;
    let mut workers = Vec::new();
    if smoke && commands.clone().next().is_some() {
        return Err("The smoke check uses the local demo endpoint".into());
    }
    for (kind, path) in [CliKind::Codex, CliKind::Claude].into_iter().zip(commands) {
        let command = PathBuf::from(path);
        if !command.is_file() {
            return Err(format!("Missing {} executable", kind.binary()).into());
        }
        let mut worker = process(&tray)
            .current_dir(root)
            .arg(format!("--{}-worker", kind.binary()))
            .arg(&command)
            .stdout(Stdio::piped())
            .spawn()?;
        let mut line = String::new();
        tokio::time::timeout(
            Duration::from_secs(10),
            tokio::io::BufReader::new(
                worker
                    .stdout
                    .take()
                    .ok_or("Missing registration")?
                    .take(1024),
            )
            .read_line(&mut line),
        )
        .await??;
        let info: Value = serde_json::from_str(&line)?;
        ai(
            &socket,
            tsunagi_ai::Command::Save {
                id: None,
                name: if kind == CliKind::Codex {
                    "Codex CLI"
                } else {
                    "Claude Code"
                }
                .into(),
                codex: true,
                cli: kind,
                selection: Some(command.display().to_string()),
                address: info["address"]
                    .as_str()
                    .ok_or("Missing worker address")?
                    .into(),
                key: Some(info["key"].as_str().ok_or("Missing worker key")?.into()),
            },
        )
        .await?;
        workers.push(worker);
    }
    if workers.is_empty() {
        demo_provider(&socket).await?;
    }
    let view = ai(&socket, tsunagi_ai::Command::Workspace).await?;
    let http = tsunagi_ai::http_client()?.no_proxy().build()?;
    let key = view
        .workspace_key
        .as_deref()
        .ok_or("Missing workspace key")?;
    let api = |body: Value| {
        http.post(format!("{}/native", view.gateway))
            .bearer_auth(key)
            .json(&body)
    };
    let (model, provider) = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let catalog: Vec<tsunagi_ai::conversation::Choice> = api(json!({"action":"catalog"}))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            if let Some((c, name)) = catalog
                .iter()
                .filter(|c| c.online)
                .find_map(|c| c.models.first().map(|name| (c, name)))
            {
                return Ok::<_, Box<dyn std::error::Error>>((
                    format!("{}/{}/{name}", c.peer, c.id),
                    c.provider.clone(),
                ));
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    })
    .await
    .map_err(|_| "The configured endpoints did not advertise a text model")??;
    seed(&view, &model, &provider).await?;
    if window || smoke {
        for name in ["Home", "Studio", "Lab"] {
            tsunagi::ipc::join_network_with_broadcast(
                &socket,
                name,
                &tsunagi::identity::NetworkSecret::generate().encode(),
                Some(false),
            )
            .await?;
        }
    }
    if smoke {
        let chat = json!({"home":view.device, "id":hex::encode(rand::random::<[u8;16]>())});
        api(json!({"action":"send","chat":chat,"message":hex::encode(rand::random::<[u8;16]>()),"text":"demo","model":model,"provider":provider})).send().await?.error_for_status()?;
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let page: tsunagi_ai::conversation::Page =
                    api(json!({"action":"page","chat":chat}))
                        .send()
                        .await?
                        .error_for_status()?
                        .json()
                        .await?;
                if page
                    .messages
                    .iter()
                    .any(|m| m.role == "assistant" && m.content.contains("Локальное демо"))
                    && !page.busy
                {
                    return Ok::<_, Box<dyn std::error::Error>>(());
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .map_err(|_| "The local demo endpoint did not finish its reply")??;
        agent.kill().await?;
        return Ok(());
    }
    let status = process(&tray)
        .current_dir(root)
        .arg(if window { "--window" } else { "--chat" })
        .env("TSUNAGI_CONTROL_SOCKET", &socket)
        .status()
        .await?;
    for mut worker in workers {
        let _ = worker.kill().await;
    }
    agent.kill().await?;
    if !status.success() {
        return Err(format!("Chat exited: {status}").into());
    }
    Ok(())
}
