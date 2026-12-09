use crate::Measurement;
use serde_json::Value;
use std::time::Instant;
use tsunagi::ai::AiReply;

fn record(v: &Value, start: Instant, m: &mut Measurement) {
    if v["choices"].as_array().into_iter().flatten().any(|c| {
        c["delta"]["content"]
            .as_str()
            .or_else(|| c["message"]["content"].as_str())
            .is_some_and(|s| !s.trim().is_empty())
    }) {
        m.first_text_ms
            .get_or_insert(start.elapsed().as_millis() as u64);
    }
    if let Some(n) = v["usage"]["completion_tokens"].as_u64() {
        m.output_tokens = Some(n);
    }
    if let Some(speed) = v["timings"]["predicted_per_second"].as_f64() {
        m.generation_speed = Some(speed);
    }
}

pub(super) async fn observe(
    mut reply: AiReply,
    start: Instant,
    m: &mut Measurement,
) -> Result<(), String> {
    if !(200..300).contains(&reply.status) {
        let status = reply.status;
        if status == 503 && reply.content_type == "application/json" {
            let body = crate::gateway::collect(reply).await?;
            if serde_json::from_slice::<Value>(&body)
                .ok()
                .is_some_and(|v| v["error"]["code"] == "codex_login_required")
            {
                return Err(
                    "Codex login unavailable. Run codex login as the endpoint owner".into(),
                );
            }
        }
        return Err(format!("Provider HTTP {status}"));
    }
    if reply.content_type == "text/event-stream" {
        let mut buf = Vec::new();
        let mut finished = false;
        while let Some(chunk) = reply.body.recv().await {
            for ch in chunk? {
                if ch != b'\n' {
                    if buf.len() >= 1024 * 1024 {
                        return Err("Provider event exceeds limit".into());
                    }
                    buf.push(ch);
                    continue;
                }
                let line = std::str::from_utf8(&buf)
                    .map_err(|_| "Invalid SSE text")?
                    .trim_end();
                if let Some(data) = line.strip_prefix("data:") {
                    if data.trim() == "[DONE]" {
                        finished = true;
                        break;
                    }
                    let value: Value =
                        serde_json::from_str(data.trim()).map_err(|_| "Invalid SSE event")?;
                    if value.get("error").is_some() {
                        return Err("Provider returned a stream error".into());
                    }
                    record(&value, start, m);
                }
                buf.clear();
            }
            if finished {
                break;
            }
        }
        if !finished {
            return Err("Provider stream ended before completion".into());
        }
    } else {
        let value: Value = serde_json::from_slice(&crate::gateway::collect(reply).await?)
            .map_err(|_| "Invalid chat response")?;
        record(&value, start, m);
    }
    m.first_text_ms
        .map(|_| ())
        .ok_or_else(|| "Model returned an empty answer".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn a_login_failure_gives_the_owner_the_recovery_command() {
        let mut reply =
            crate::provider::one(serde_json::json!({"error":{"code":"codex_login_required"}}));
        reply.status = 503;
        let result = observe(reply, Instant::now(), &mut Measurement::default()).await;
        assert!(result.is_err_and(|e| e.contains("codex login")));
    }
}
