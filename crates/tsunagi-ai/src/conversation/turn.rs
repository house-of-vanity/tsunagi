use super::*;
use tokio::sync::mpsc;
use tsunagi::ai::{AiCall, AiReply};

pub(super) fn route(model: &str) -> Result<(EndpointId, [u8; 16], &str), String> {
    let mut parts = model.splitn(3, '/');
    let peer = parts
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or("Invalid model device")?;
    let endpoint = parse_id(parts.next().unwrap_or_default())?;
    let name = parts
        .next()
        .filter(|s| !s.is_empty() && s.len() <= 512)
        .ok_or("Invalid model name")?;
    Ok((peer, endpoint, name))
}
// Every provider, including a text-only adapter, can produce the same portable drawing.
pub const DRAW_INSTRUCTIONS: &str = r##"You may draw inline when it helps. Emit a fenced block labelled tsunagi-draw containing one JSON object: {"width":400,"height":120,"alt":"description","shapes":[{"type":"line","points":[[12,40],[90,65]],"color":"#477aff"},{"type":"rect","x":20,"y":12,"w":48,"h":16,"fill":"#89baec"},{"type":"ellipse","x":40,"y":35,"w":18,"h":18,"fill":"#488c76"},{"type":"text","x":80,"y":15,"text":"label"}]}. Polygon and polyline accept points; a curve uses four cubic Bezier points. Coordinates are local. Use up to 256 shapes, static geometry and short readable labels. Preserve earlier drawings when reasoning about them."##;
enum Delta {
    Text(String),
    Drawing,
}
async fn stream(mut reply: AiReply, tx: mpsc::Sender<Delta>) -> Result<(), String> {
    if !(200..300).contains(&reply.status) {
        return Err(format!("Provider HTTP {}", reply.status));
    }
    let mut drawings = tools::DrawCalls::default();
    if !reply.content_type.starts_with("text/event-stream") {
        let body = crate::gateway::collect(reply).await?;
        let v: Value = serde_json::from_slice(&body).map_err(|_| "Invalid provider response")?;
        let message = &v["choices"][0]["message"];
        drawings.append(message)?;
        let text =
            message["content"].as_str().unwrap_or_default().to_owned() + &drawings.finish()?;
        tx.send(Delta::Text(text))
            .await
            .map_err(|_| "Response cancelled")?;
        return Ok(());
    }
    let mut line = Vec::new();
    let mut finished = false;
    while let Some(chunk) = reply.body.recv().await {
        for b in chunk? {
            if b != b'\n' {
                if line.len() >= tsunagi::config::AI_OBJECT_BYTES {
                    return Err("Provider event is too large".into());
                }
                line.push(b);
                continue;
            }
            if let Some(data) = std::str::from_utf8(&line)
                .map_err(|_| "Invalid provider text")?
                .trim_end()
                .strip_prefix("data:")
            {
                let data = data.trim();
                if data == "[DONE]" {
                    let tail = drawings.finish()?;
                    if !tail.is_empty() {
                        tx.send(Delta::Text(tail))
                            .await
                            .map_err(|_| "Response cancelled")?;
                    }
                    return Ok(());
                }
                let v: Value = serde_json::from_str(data).map_err(|_| "Invalid provider event")?;
                if v.get("error").is_some() {
                    return Err("Provider reported a stream error".into());
                }
                let drawing = drawings.drawing();
                drawings.append(&v["choices"][0]["delta"])?;
                if !drawing && drawings.drawing() {
                    tx.send(Delta::Drawing)
                        .await
                        .map_err(|_| "Response cancelled")?;
                }
                if let Some(text) = v["choices"][0]["delta"]["content"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                {
                    tx.send(Delta::Text(text.into()))
                        .await
                        .map_err(|_| "Response cancelled")?;
                }
                finished |= v["choices"][0]["finish_reason"].is_string();
            }
            line.clear();
        }
    }
    if finished {
        let tail = drawings.finish()?;
        if !tail.is_empty() {
            tx.send(Delta::Text(tail))
                .await
                .map_err(|_| "Response cancelled")?;
        }
        Ok(())
    } else {
        Err("Provider stream was interrupted".into())
    }
}
pub(super) async fn run(s: &Arc<Service>, p: EndpointId, sub: &Submission) -> Result<bool, String> {
    let id = sub.chat.object()?;
    let (version, mut doc) = match load(s, p, id).await? {
        Some((_, None)) => return Err("Chat was deleted".into()),
        Some((v, Some(d))) => (v, d),
        None if id.home == s.agent.endpoint_id() => {
            (0, empty(&sub.text.chars().take(80).collect::<String>()))
        }
        None => return Ok(false),
    };
    let mid = &sub.message;
    let known = doc["conversation"]["history"]["messages"]
        .get(mid)
        .is_some();
    let run = &doc["run"];
    if run.is_object() {
        chain(&doc)?;
        {
            let mut observed = s
                .conversations
                .observed
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mark = observed.entry((p, id)).or_insert((version, Instant::now()));
            if mark.0 != version {
                *mark = (version, Instant::now());
            }
            if mark.1.elapsed() < Duration::from_secs(90) {
                return Ok(false);
            }
            observed.remove(&(p, id));
        }
        let last = doc["conversation"]["history"]["currentId"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        if let Some(reply) = doc["conversation"]["history"]["messages"].get_mut(&last) {
            reply["done"] = json!(true);
            reply["error"] = json!({"content":"Previous response was interrupted"});
        }
        doc["run"] = Value::Null;
        if known {
            return Ok(save(s, p, id, version, Some(&doc)).await.is_ok());
        }
    } else if known {
        return Ok(true);
    }
    let (peer, endpoint, model) = route(&sub.model)?;
    let mut transcript = vec![json!({"role":"system","content":DRAW_INSTRUCTIONS})];
    for m in chain(&doc)? {
        if m["error"].is_null() && matches!(m["role"].as_str(), Some("assistant" | "user")) {
            let mut content = m["content"].as_str().unwrap_or_default().to_owned();
            if let Some(output) = m["output"].as_array() {
                for item in output
                    .iter()
                    .filter(|i| i["type"] == "function_call_output")
                {
                    content.push('\n');
                    content.push_str(&item.to_string());
                }
            }
            transcript.push(json!({"role":m["role"],"content":content}));
        }
    }
    transcript.push(json!({"role":"user","content":sub.text}));
    let mut payload = json!({"model":model,"messages":transcript,"stream":true});
    let tools = sub.provider == "http";
    if tools {
        payload["tools"] = json!([tools::draw_tool()]);
    }
    if payload.to_string().len() > tsunagi::config::AI_REQUEST_LIMIT {
        return Err("Conversation exceeds the provider request limit".into());
    }
    let aid = hex::encode(rand::random::<[u8; 16]>());
    let c = &mut doc["conversation"];
    let h = &mut c["history"];
    let prev = h["currentId"].clone();
    if let Some(parent) = prev.as_str() {
        let children = &mut h["messages"][parent]["childrenIds"];
        if let Some(children) = children.as_array_mut() {
            children.push(json!(mid));
        } else {
            *children = json!([mid]);
        }
    }
    h["messages"][mid] = json!({"id":mid,"role":"user","parentId":prev,"childrenIds":[aid],"content":sub.text,"timestamp":now()});
    h["messages"][&aid] = json!({"id":aid,"role":"assistant","parentId":mid,"childrenIds":[],"content":"","timestamp":now(),"model":sub.model,"provider":sub.provider,"modelName":model,"done":false});
    h["currentId"] = json!(aid);
    c["models"] = json!([sub.model]);
    doc["route"] = json!({"selected":sub.model,"active":sub.model});
    doc["run"] = json!({"token":aid,"origin":s.agent.endpoint_id().to_string(),"message":mid});
    let overhead = doc.to_string().len() + 512;
    if overhead >= tsunagi::config::AI_OBJECT_BYTES {
        return Err("Chat is full. Start a new conversation.".into());
    }
    let Ok(mut version) = save(s, p, id, version, Some(&doc)).await else {
        return Ok(false);
    };
    let scope = Scope {
        profile: p,
        network: None,
    };
    let (tx, mut rx) = mpsc::channel(tsunagi::config::AI_QUEUE);
    let generate = async {
        let invoke = |body: &Value| {
            s.invoke_session(
                scope,
                peer,
                AiCall::Chat {
                    endpoint,
                    json: body.to_string().into_bytes(),
                },
                true,
                Some(id.id),
            )
        };
        let mut reply = invoke(&payload).await?;
        if tools && matches!(reply.status, 400 | 422) {
            // Text-only HTTP adapters often reject the tools field at validation.
            if let Some(fields) = payload.as_object_mut() {
                fields.remove("tools");
            }
            reply = invoke(&payload).await?;
        }
        stream(reply, tx).await
    };
    tokio::pin!(generate);
    let mut result = None;
    let mut buf = String::new();
    let mut encoded = 0;
    let mut published = 0;
    let mut last = Instant::now();
    let mut progress = Instant::now();
    let mut tick = tokio::time::interval(Duration::from_millis(180));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let mut activity_changed = false;
        tokio::select! {
            done = &mut generate, if result.is_none() => {
                result = Some(done);
                continue;
            }
            delta = rx.recv() => match delta {
                Some(Delta::Drawing) => {
                    doc["run"]["drawing"]=json!(true);
                    activity_changed=true;
                    progress=Instant::now();
                }
                Some(Delta::Text(text)) => {
                    progress = Instant::now();
                    encoded += json!(text).to_string().len() - 2;
                    if encoded + overhead > tsunagi::config::AI_OBJECT_BYTES {
                        result = Some(Err("Answer reached the chat size limit".into()));
                        break;
                    }
                    buf.push_str(&text);
                    if published > 0 { continue; }
                }
                None => {
                    if result.is_none() { result = Some((&mut generate).await); }
                    break;
                }
            },
            _ = tick.tick() => {}
        }
        if progress.elapsed() >= Duration::from_secs(180) {
            result = Some(Err("Provider timed out".into()));
            break;
        }
        if activity_changed || published != buf.len() || last.elapsed() >= Duration::from_secs(10) {
            doc["conversation"]["history"]["messages"][&aid]["content"] = json!(&buf);
            let Ok(v) = save(s, p, id, version, Some(&doc)).await else {
                return Ok(false);
            };
            version = v;
            last = Instant::now();
            published = buf.len();
        }
    }
    let reply = &mut doc["conversation"]["history"]["messages"][&aid];
    reply["content"] = json!(&buf);
    reply["done"] = json!(true);
    if let Some(err) = result.and_then(Result::err).or_else(|| {
        buf.is_empty()
            .then(|| "Model returned an empty answer".into())
    }) {
        reply["error"] = json!({"content":err.chars().take(256).collect::<String>()});
    }
    doc["run"] = Value::Null;
    Ok(save(s, p, id, version, Some(&doc)).await.is_ok())
}
