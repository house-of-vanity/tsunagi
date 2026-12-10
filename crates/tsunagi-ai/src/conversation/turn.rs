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
pub const AIRS_INSTRUCTIONS: &str = r##"You are Airs, the AI assistant built on the Tsunagi mesh. Introduce yourself as Airs when asked who you are. Keep the same name and identity with every profile and provider. Adapt your approach to the user's preferences and the conversation supplied by the active profile. Identify a serving model or provider separately if asked. You may draw inline when it helps. Emit a fenced block labelled tsunagi-draw containing one JSON object: {"width":400,"height":120,"alt":"description","shapes":[{"type":"line","points":[[12,40],[90,65]],"color":"#477aff"},{"type":"rect","x":20,"y":12,"w":48,"h":16,"fill":"#89baec"},{"type":"ellipse","x":40,"y":35,"w":18,"h":18,"fill":"#488c76"},{"type":"text","x":80,"y":15,"text":"label"}]}. Polygon and polyline accept points; a curve uses four cubic Bezier points. Coordinates are local. Use up to 256 shapes, static geometry and short readable labels. Preserve earlier drawings when reasoning about them."##;
enum Delta {
    Text(String),
    Drawing,
    Codex(CodexActivity),
    Usage(Option<u64>, Option<u64>),
}
enum Failure {
    Unavailable,
    Invalid(String),
}
impl From<String> for Failure {
    fn from(s: String) -> Self {
        Self::Invalid(s)
    }
}
impl From<&str> for Failure {
    fn from(s: &str) -> Self {
        Self::Invalid(s.into())
    }
}
async fn stream(mut reply: AiReply, tx: mpsc::Sender<Delta>, codex: bool) -> Result<(), Failure> {
    let mut drawings = tools::DrawCalls::default();
    let mut previous_usage = (None, None);
    if !reply.content_type.starts_with("text/event-stream") {
        let body = crate::gateway::collect(reply).await.map_err(|e| {
            if e == "Provider response exceeds limit" {
                Failure::Invalid(e)
            } else {
                Failure::Unavailable
            }
        })?;
        let v: Value = serde_json::from_slice(&body).map_err(|_| "Invalid provider response")?;
        send_usage(&v, &mut previous_usage, &tx).await?;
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
        for b in chunk.map_err(|_| Failure::Unavailable)? {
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
                    return Err(Failure::Unavailable);
                }
                send_usage(&v, &mut previous_usage, &tx).await?;
                if codex
                    && let Some(value) = v.get("tsunagi_activity")
                    && let Ok(activity) = CodexActivity::deserialize(value)
                {
                    tx.send(Delta::Codex(activity))
                        .await
                        .map_err(|_| "Response cancelled")?;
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
        Err(Failure::Unavailable)
    }
}
async fn send_usage(
    v: &Value,
    previous: &mut (Option<u64>, Option<u64>),
    tx: &mpsc::Sender<Delta>,
) -> Result<(), Failure> {
    let usage = &v["usage"];
    let counts = (
        usage["prompt_tokens"].as_u64().or(previous.0),
        usage["completion_tokens"].as_u64().or(previous.1),
    );
    if counts != *previous {
        *previous = counts;
        tx.send(Delta::Usage(counts.0, counts.1))
            .await
            .map_err(|_| "Response cancelled")?;
    }
    Ok(())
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
    let resuming = known && doc["run"]["message"] == *mid;
    if doc["run"].is_object() {
        chain(&doc)?;
        if doc["run"]["waiting"] == true {
            if !resuming {
                return Ok(false);
            }
        } else {
            let recent = {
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
                    true
                } else {
                    observed.remove(&(p, id));
                    false
                }
            };
            if recent {
                return Ok(false);
            }
            if !resuming {
                let last = doc["conversation"]["history"]["currentId"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();
                if let Some(reply) = doc["conversation"]["history"]["messages"].get_mut(&last) {
                    reply["done"] = json!(true);
                    reply["error"] = json!({"content":"Previous response was interrupted"});
                }
                doc["run"] = Value::Null;
                return Ok(save(s, p, id, version, Some(&doc)).await.is_ok() && known);
            }
        }
    } else if known {
        return Ok(true);
    }
    let (_, _, model) = route(&sub.model)?;
    let scope = Scope {
        profile: p,
        network: None,
    };
    let mut transcript = vec![json!({"role":"system","content":AIRS_INSTRUCTIONS})];
    for m in chain(&doc)? {
        if m["id"] == *mid {
            break;
        }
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
    if payload.to_string().len() > tsunagi::config::AI_REQUEST_LIMIT {
        return Err("Conversation exceeds the provider request limit".into());
    }
    let aid = if resuming {
        doc["run"]["token"]
            .as_str()
            .ok_or("Missing response token")?
            .to_owned()
    } else {
        hex::encode(rand::random::<[u8; 16]>())
    };
    if resuming && doc["run"]["retryAfter"].as_u64().is_some_and(|n| n > now()) {
        return Ok(false);
    }
    let previous_network =
        (doc["route"]["selected"] == sub.model).then(|| doc["route"]["network"].clone());
    if !resuming {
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
        doc["route"]["network"] = sub
            .network
            .map_or_else(|| previous_network.unwrap_or(Value::Null), |n| json!(n));
    }
    // A turn keeps the same user and assistant IDs across all attempts. The CAS below
    // also fences concurrent submitters and stop/delete before each upstream call.
    let mut version = version;
    loop {
        let catalog = choices(s, scope).await?;
        let current = doc["route"]["active"]
            .as_str()
            .unwrap_or(&sub.model)
            .to_owned();
        let wanted_name = route(&current)?.2;
        let allowed_network: Option<tsunagi::NetworkId> =
            serde_json::from_value(doc["route"]["network"].clone()).unwrap_or_default();
        let next = next_model(&catalog, &current, &sub.provider, allowed_network, |key| {
            doc["run"]["failed"][key]
                .as_u64()
                .is_none_or(|until| until <= now())
        });
        let Some((key, choice, name)) = next else {
            if doc["run"]["waiting"] != true {
                doc["run"]["waiting"] = json!(true);
                doc["run"]["drawing"] = json!(false);
                doc["run"]["codexActivity"] = Value::Null;
                doc["conversation"]["history"]["messages"][&aid]["content"] = json!("");
                let _ = save(s, p, id, version, Some(&doc)).await;
            }
            return Ok(false);
        };
        let label = if name == "auto" {
            choice.label.clone()
        } else {
            format!("{name} · {}", choice.label)
        };
        let display = format!("{label} · {}", choice.host);
        let reply = &mut doc["conversation"]["history"]["messages"][&aid];
        if key != current {
            let old = reply["routeLabel"].as_str().unwrap_or(wanted_name);
            let notice = if old == display {
                format!("Модель заменена · {display} → {}…", &key[..8])
            } else {
                format!("Модель заменена · {old} → {display}")
            };
            reply["routeNotice"] = json!(notice);
        }
        reply["routeLabel"] = json!(display);
        reply["content"] = json!("");
        reply["model"] = json!(key);
        reply["modelName"] = json!(name);
        reply["provider"] = json!(choice.provider);
        let started = Instant::now();
        let mut stats = TurnStats::default();
        reply["stats"] = json!(stats);
        doc["route"] =
            json!({"active":key,"selected":key,"network":allowed_network.or(choice.network)});
        doc["conversation"]["models"] = json!([key]);
        doc["run"]["waiting"] = json!(false);
        doc["run"]["drawing"] = json!(false);
        doc["run"]["codexActivity"] = Value::Null;
        payload["model"] = json!(name);
        payload["stream_options"] = json!({"include_usage":true});
        if choice.provider == "http" {
            payload["tools"] = json!([tools::draw_tool()]);
        } else if let Some(o) = payload.as_object_mut() {
            o.remove("tools");
        }
        if payload.to_string().len() > tsunagi::config::AI_REQUEST_LIMIT {
            return Err("Conversation exceeds the provider request limit".into());
        }
        let overhead = doc.to_string().len() + 512;
        if overhead >= tsunagi::config::AI_OBJECT_BYTES {
            return Err("Chat is full. Start a new conversation.".into());
        }
        let Ok(next) = save(s, p, id, version, Some(&doc)).await else {
            return Ok(false);
        };
        version = next;
        let (peer, endpoint, _) = route(&key)?;
        let tools = choice.provider == "http";
        let mut changes = s.conversations.changes.subscribe();
        let mut stamp = *changes.borrow_and_update();
        let (tx, mut rx) = mpsc::channel(tsunagi::config::AI_QUEUE);
        let generate = async {
            let invoke = |body: &Value| {
                s.invoke_session(
                    Scope {
                        network: choice.network,
                        ..scope
                    },
                    peer,
                    AiCall::Chat {
                        endpoint,
                        json: body.to_string().into_bytes(),
                    },
                    true,
                    Some(id.id),
                )
            };
            let mut reply = invoke(&payload).await.map_err(|_| Failure::Unavailable)?;
            if tools && matches!(reply.status, 400 | 422) {
                if let Some(fields) = payload.as_object_mut() {
                    fields.remove("stream_options");
                }
                reply = invoke(&payload).await.map_err(|_| Failure::Unavailable)?;
            }
            if tools && matches!(reply.status, 400 | 422) {
                if let Some(fields) = payload.as_object_mut() {
                    fields.remove("tools");
                }
                reply = invoke(&payload).await.map_err(|_| Failure::Unavailable)?;
            }
            if !(200..300).contains(&reply.status) {
                let status = reply.status;
                let error = format!("Provider HTTP {status}");
                return Err(
                    if matches!(status, 401 | 403 | 404 | 408 | 410 | 429 | 500..=599) {
                        Failure::Unavailable
                    } else {
                        Failure::Invalid(error)
                    },
                );
            }
            stream(reply, tx, choice.provider == "codex").await
        };
        tokio::pin!(generate);
        let mut result = None;
        let mut buf = String::new();
        let mut encoded = 0;
        let mut published = 0;
        let mut usage_dirty = false;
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
                    Some(Delta::Codex(activity)) => {
                        let phase = json!(activity);
                        activity_changed = doc["run"]["codexActivity"] != phase;
                        doc["run"]["codexActivity"] = phase;
                        progress = Instant::now();
                    }
                    Some(Delta::Drawing) => {
                        doc["run"]["drawing"]=json!(true);
                        activity_changed=true;
                        progress=Instant::now();
                    }
                    Some(Delta::Usage(input, output)) => {
                        stats.input_tokens = input;
                        stats.output_tokens = output;
                        usage_dirty = true;
                        progress = Instant::now();
                        // Coalesce usage with text on the next publication tick.
                    }
                    Some(Delta::Text(text)) => {
                        if !text.is_empty() {
                            stats.first_text_ms.get_or_insert_with(|| started.elapsed().as_millis() as u64);
                            stats.characters += text.chars().count() as u64;
                        }
                        progress = Instant::now();
                        encoded += json!(text).to_string().len() - 2;
                        if encoded + overhead > tsunagi::config::AI_OBJECT_BYTES {
                            result = Some(Err("Answer reached the chat size limit".into()));
                            break;
                        }
                        buf.push_str(&text);
                        activity_changed = !doc["run"]["codexActivity"].is_null();
                        doc["run"]["codexActivity"] = Value::Null;
                        if published > 0 && !activity_changed { continue; }
                    }
                    None => {
                        if result.is_none() { result = Some((&mut generate).await); }
                        break;
                    }
                },
                Ok(()) = changes.changed() => {
                    let next=*changes.borrow_and_update();
                    if next[1]!=stamp[1] && !choices(s,scope).await?.iter().any(|c|c.peer==peer && c.id==choice.id && c.models.iter().any(|m|m==name)) {
                        result=Some(Err(Failure::Unavailable));
                        break;
                    }
                    stamp=next;
                }
                _ = tick.tick() => {}
            }
            if progress.elapsed() >= Duration::from_secs(180) {
                result = Some(Err(Failure::Unavailable));
                break;
            }
            if activity_changed
                || published != buf.len()
                || (usage_dirty && last.elapsed() >= Duration::from_millis(180))
                || last.elapsed() >= Duration::from_secs(10)
            {
                stats.elapsed_ms = started.elapsed().as_millis() as u64;
                doc["conversation"]["history"]["messages"][&aid]["stats"] = json!(stats);
                doc["conversation"]["history"]["messages"][&aid]["content"] = json!(&buf);
                let Ok(v) = save(s, p, id, version, Some(&doc)).await else {
                    return Ok(false);
                };
                version = v;
                last = Instant::now();
                published = buf.len();
                usage_dirty = false;
            }
        }
        let failure = result.and_then(Result::err);
        if matches!(failure, Some(Failure::Unavailable)) {
            // Cool down this route even if its metadata is healthy (e.g. quota).
            let failed = &mut doc["run"]["failed"];
            if let Some(map) = failed.as_object_mut() {
                map.retain(|_, t| t.as_u64().is_some_and(|n| n > now()));
                if map.len() >= 32 {
                    doc["run"]["waiting"] = json!(true);
                    doc["run"]["retryAfter"] = json!(now() + 15);
                    let _ = save(s, p, id, version, Some(&doc)).await;
                    return Ok(false);
                }
            }
            doc["run"]["failed"][&key] = json!(now() + 15);
            continue;
        }
        let reply = &mut doc["conversation"]["history"]["messages"][&aid];
        stats.elapsed_ms = started.elapsed().as_millis() as u64;
        reply["stats"] = json!(stats);
        reply["content"] = json!(buf);
        reply["done"] = json!(true);
        if let Some(err) = failure
            .and_then(|f| match f {
                Failure::Invalid(e) => Some(e),
                _ => None,
            })
            .or_else(|| {
                buf.is_empty()
                    .then(|| "Model returned an empty answer".into())
            })
        {
            reply["error"] = json!({"content":err.chars().take(256).collect::<String>()});
        }
        doc["run"] = Value::Null;
        return Ok(save(s, p, id, version, Some(&doc)).await.is_ok());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn streamed_activity_is_optional_and_stays_out_of_the_reply_text() {
        for codex in [true, false] {
            let (send, body) = mpsc::channel(2);
            let (tx, mut rx) = mpsc::channel(3);
            let first = "data: {\"tsunagi_activity\":\"think";
            let last = "ing\"}\n\ndata: {\"tsunagi_activity\":\"future\"}\n\ndata: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: [DONE]\n\n";
            assert!(send.try_send(Ok(first.into())).is_ok());
            assert!(send.try_send(Ok(last.into())).is_ok());
            drop(send);
            let reply = AiReply {
                status: 200,
                content_type: "text/event-stream".into(),
                body,
            };
            assert!(stream(reply, tx, codex).await.is_ok());
            if codex {
                assert!(matches!(
                    rx.recv().await,
                    Some(Delta::Codex(CodexActivity::Thinking))
                ));
            }
            assert!(matches!(rx.recv().await, Some(Delta::Text(text)) if text == "hi"));
            assert!(rx.recv().await.is_none());
        }
    }
}
