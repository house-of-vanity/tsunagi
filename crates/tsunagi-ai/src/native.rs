//! Native CLI transports for visible replies, usage and public turn activity.
use crate::codex_cli::{self, CliKind};
use crate::conversation::CodexActivity;
use serde_json::{Value, json};
use std::{
    io::{self, Error},
    path::Path,
    process::Stdio,
};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::sync::mpsc;

pub(super) type Sender = mpsc::Sender<Result<bytes::Bytes, io::Error>>;

pub(super) struct Answer<'a> {
    tx: &'a Sender,
    streaming: bool,
    id: String,
    created: u64,
    pub text: String,
    usage: Value,
}
impl<'a> Answer<'a> {
    pub fn new(tx: &'a Sender, streaming: bool) -> Self {
        Self {
            tx,
            streaming,
            id: hex::encode(rand::random::<[u8; 12]>()),
            created: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            text: String::new(),
            usage: Value::Null,
        }
    }
    async fn send(&self, s: String) -> io::Result<()> {
        self.tx
            .send(Ok(s.into()))
            .await
            .map_err(|_| Error::other("Client disconnected"))
    }
    fn chunk(&self, delta: Value, finish: Value) -> Value {
        json!({"id":self.id,"object":"chat.completion.chunk","created":self.created,"model":"auto",
          "choices":[{"index":0,"delta":delta,"finish_reason":finish}],"usage":self.usage})
    }
    async fn delta(&mut self, text: &str) -> io::Result<()> {
        if self.text.len().saturating_add(text.len()) > 4 * 1024 * 1024 {
            return Err(Error::other("CLI reply exceeds limit"));
        }
        self.text.push_str(text);
        if self.streaming && !text.is_empty() {
            self.send(format!(
                "data: {}\n\n",
                self.chunk(json!({"content":text}), Value::Null)
            ))
            .await?;
        }
        Ok(())
    }
    pub async fn finish(&self) -> io::Result<()> {
        if self.text.is_empty() {
            return Err(Error::other("CLI returned no text"));
        }
        if self.streaming {
            self.send(format!(
                "data: {}\n\ndata: [DONE]\n\n",
                self.chunk(json!({}), json!("stop"))
            ))
            .await
        } else {
            self.send(json!({"id":self.id,"object":"chat.completion","created":self.created,"model":"auto","choices":[{"index":0,"message":{"role":"assistant","content":self.text},"finish_reason":"stop"}],"usage":self.usage}).to_string()).await
        }
    }
    fn tokens(&mut self, input: &Value, output: &Value) {
        if let Some(i) = input.as_u64() {
            self.usage["prompt_tokens"] = json!(i);
        }
        if let Some(o) = output.as_u64() {
            self.usage["completion_tokens"] = json!(o);
        }
        if let (Some(i), Some(o)) = (
            self.usage["prompt_tokens"].as_u64(),
            self.usage["completion_tokens"].as_u64(),
        ) {
            self.usage["total_tokens"] = json!(i.saturating_add(o));
        }
    }
    async fn report_tokens(&mut self, input: &Value, output: &Value) -> io::Result<()> {
        let previous = self.usage.clone();
        self.tokens(input, output);
        if self.streaming && previous != self.usage {
            self.send(format!("data: {}\n\n", self.chunk(json!({}), Value::Null)))
                .await?;
        }
        Ok(())
    }
    async fn activity(&self, phase: CodexActivity) -> io::Result<()> {
        if self.streaming {
            let mut chunk = self.chunk(json!({}), Value::Null);
            chunk["tsunagi_activity"] = json!(phase);
            self.send(format!("data: {chunk}\n\n")).await?;
        }
        Ok(())
    }
}
async fn event(reader: &mut (impl AsyncBufRead + Unpin)) -> io::Result<Value> {
    const LIMIT: u64 = 4 * 1024 * 1024;
    let mut line = Vec::new();
    let n = reader.take(LIMIT).read_until(b'\n', &mut line).await?;
    if n == 0 || n >= LIMIT as usize {
        return Err(Error::other("Missing or oversized CLI event"));
    }
    serde_json::from_slice(&line).map_err(|_| Error::other("Invalid CLI event"))
}
async fn write(input: &mut (impl AsyncWrite + Unpin), msg: Value) -> io::Result<()> {
    input.write_all(msg.to_string().as_bytes()).await?;
    input.write_all(b"\n").await?;
    input.flush().await
}
fn session(value: &Value) -> Option<&str> {
    value.as_str().filter(|s| {
        s.len() == 36
            && s.bytes().enumerate().all(|(i, b)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    b == b'-'
                } else {
                    b.is_ascii_hexdigit()
                }
            })
    })
}
async fn result(reader: &mut (impl AsyncBufRead + Unpin), id: u64) -> io::Result<Value> {
    loop {
        let ev = event(reader).await?;
        if ev["id"] == id {
            return ev
                .get("result")
                .cloned()
                .ok_or_else(|| Error::other("Codex rejected the request"));
        }
    }
}
async fn codex(
    input: &mut (impl AsyncWrite + Unpin),
    reader: &mut (impl AsyncBufRead + Unpin),
    prompt: &str,
    resume: Option<&str>,
    private: bool,
    answer: &mut Answer<'_>,
) -> io::Result<String> {
    write(input,json!({"id":1,"method":"initialize","params":{"capabilities":{"experimentalApi":true},"clientInfo":{"name":"tsunagi","title":"Tsunagi","version":env!("CARGO_PKG_VERSION")}}})).await?;
    result(reader, 1).await?;
    write(input, json!({"method":"initialized"})).await?;
    let mut params = json!({"sandbox":"read-only","approvalPolicy":"never","config":{"features.shell_tool":false,"features.apps":false,"features.computer_use":false,"features.browser_use":false,"web_search":"disabled","mcp_servers":{}}});
    let method = if let Some(id) = resume {
        params["threadId"] = json!(id);
        "thread/resume"
    } else {
        params["ephemeral"] = json!(!private);
        params["environments"] = json!([]);
        "thread/start"
    };
    write(input, json!({"id":2,"method":method,"params":params})).await?;
    let thread = result(reader, 2).await?;
    let id =
        session(&thread["thread"]["id"]).ok_or_else(|| Error::other("Invalid Codex thread"))?;
    write(input,json!({"id":3,"method":"turn/start","params":{"threadId":id,"environments":[],"input":[{"type":"text","text":prompt}]}})).await?;
    let mut active_item = String::new();
    let mut start = 0;
    loop {
        let ev = event(reader).await?;
        if ev.get("id").is_some() {
            if ev.get("error").is_some() {
                return Err(Error::other("Codex rejected the turn"));
            }
            if ev.get("method").is_some() {
                write(
                    input,
                    json!({"id":ev["id"],"error":{"code":-32601,"message":"No host actions"}}),
                )
                .await?;
            }
            continue;
        }
        let p = &ev["params"];
        if p["threadId"] != id {
            continue;
        }
        match ev["method"].as_str() {
            Some("turn/started") => answer.activity(CodexActivity::Working).await?,
            Some("item/started") if p["item"]["type"] == "reasoning" => {
                answer.activity(CodexActivity::Thinking).await?;
            }
            Some("item/agentMessage/delta") => {
                let item = p["itemId"]
                    .as_str()
                    .ok_or_else(|| Error::other("Missing Codex item id"))?;
                if item != active_item {
                    active_item = item.to_owned();
                    start = answer.text.len();
                }
                if let Some(text) = p["delta"].as_str() {
                    answer.delta(text).await?;
                }
            }
            Some("item/completed") if p["item"]["type"] == "agentMessage" => {
                if let Some(text) = p["item"]["text"].as_str() {
                    let prefix = if p["item"]["id"] == active_item {
                        &answer.text[start..]
                    } else {
                        ""
                    };
                    if let Some(suffix) = text.strip_prefix(prefix) {
                        answer.delta(suffix).await?;
                    }
                }
            }
            Some("thread/tokenUsage/updated") => {
                let u = &p["tokenUsage"]["last"];
                answer
                    .report_tokens(&u["inputTokens"], &u["outputTokens"])
                    .await?;
            }
            Some("turn/completed") => {
                return if p["turn"]["status"] == "completed" {
                    Ok(id.to_owned())
                } else {
                    Err(Error::other("Codex turn interrupted"))
                };
            }
            _ => {}
        }
    }
}

async fn claude(
    reader: &mut (impl AsyncBufRead + Unpin),
    answer: &mut Answer<'_>,
) -> io::Result<Option<String>> {
    loop {
        let ev = event(reader).await?;
        if !ev["parent_tool_use_id"].is_null() {
            continue;
        }
        match ev["type"].as_str() {
            Some("stream_event")
                if ev["event"]["type"] == "message_start"
                    || ev["event"]["type"] == "message_delta" =>
            {
                let event = &ev["event"];
                let u = event.get("usage").unwrap_or(&event["message"]["usage"]);
                answer
                    .report_tokens(&u["input_tokens"], &u["output_tokens"])
                    .await?;
            }
            Some("stream_event") if ev["event"]["delta"]["type"] == "text_delta" => {
                if let Some(text) = ev["event"]["delta"]["text"].as_str() {
                    answer.delta(text).await?;
                }
            }
            Some("result") => {
                if ev["is_error"] == true || ev["subtype"] != "success" {
                    return Err(Error::other("Claude turn failed"));
                }
                if let Some(suffix) = ev["result"]
                    .as_str()
                    .and_then(|s| s.strip_prefix(&answer.text))
                {
                    answer.delta(suffix).await?;
                }
                answer.tokens(&ev["usage"]["input_tokens"], &ev["usage"]["output_tokens"]);
                return Ok(session(&ev["session_id"]).map(str::to_owned));
            }
            _ => {}
        }
    }
}
pub(super) async fn turn(
    kind: CliKind,
    path: &Path,
    prompt: &str,
    resume: Option<&str>,
    private: bool,
    answer: &mut Answer<'_>,
) -> io::Result<Option<String>> {
    let mut cmd = codex_cli::command(path);
    match kind {
        CliKind::Codex => {
            cmd.args([
                "app-server",
                "--listen",
                "stdio://",
                "-c",
                "mcp_servers={}",
                "-c",
                "features.plugins=false",
                "-c",
                "features.hooks=false",
                "-c",
                "features.multi_agent=false",
                "-c",
                "features.multi_agent_v2=false",
                "-c",
                "web_search=\"disabled\"",
                "--disable",
                "shell_tool",
                "--disable",
                "apps",
                "--disable",
                "computer_use",
                "--disable",
                "browser_use",
            ]);
        }
        CliKind::Claude => {
            cmd.args([
                "-p",
                "--verbose",
                "--output-format",
                "stream-json",
                "--include-partial-messages",
                "--tools",
                "",
                "--strict-mcp-config",
                "--disallowedTools",
                "mcp__*",
                "--safe-mode",
            ]);
            if let Some(id) = resume {
                cmd.args(["--resume", id]);
            } else if !private {
                cmd.arg("--no-session-persistence");
            }
        }
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let mut input = child
        .stdin
        .take()
        .ok_or_else(|| Error::other("Missing CLI stdin"))?;
    let mut reader = BufReader::new(
        child
            .stdout
            .take()
            .ok_or_else(|| Error::other("Missing CLI stdout"))?,
    );
    let result = match kind {
        CliKind::Codex => {
            let result = codex(&mut input, &mut reader, prompt, resume, private, answer)
                .await
                .map(Some);
            drop(input);
            result
        }
        CliKind::Claude => {
            input.write_all(prompt.as_bytes()).await?;
            drop(input);
            claude(&mut reader, answer).await
        }
    };
    drop(reader);
    if tokio::time::timeout(std::time::Duration::from_secs(1), child.wait())
        .await
        .is_err()
    {
        let _ = child.kill().await;
    }
    result
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    const ID: &str = "01234567-89ab-cdef-0123-456789abcdef";
    async fn part(rx: &mut mpsc::Receiver<Result<bytes::Bytes, io::Error>>) -> String {
        let bytes = tokio::time::timeout(std::time::Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }
    #[tokio::test]
    async fn codex_exposes_each_delta_before_turn_completion_and_deduplicates_the_final_item() {
        let (client, server) = tokio::io::duplex(8192);
        let (cin, mut out) = tokio::io::split(client);
        let (sin, mut events) = tokio::io::split(server);
        let mut requests = BufReader::new(sin);
        let (tx, mut rx) = mpsc::channel(8);
        let task = tokio::spawn(async move {
            let mut answer = Answer::new(&tx, true);
            let id = codex(
                &mut out,
                &mut BufReader::new(cin),
                "hello",
                None,
                true,
                &mut answer,
            )
            .await
            .unwrap();
            assert_eq!(id, ID);
            answer.finish().await.unwrap();
            answer.text
        });
        assert_eq!(event(&mut requests).await.unwrap()["method"], "initialize");
        write(&mut events, json!({"id":1,"result":{}}))
            .await
            .unwrap();
        assert_eq!(event(&mut requests).await.unwrap()["method"], "initialized");
        assert_eq!(
            event(&mut requests).await.unwrap()["method"],
            "thread/start"
        );
        write(&mut events, json!({"id":2,"result":{"thread":{"id":ID}}}))
            .await
            .unwrap();
        assert_eq!(event(&mut requests).await.unwrap()["method"], "turn/start");
        write(
            &mut events,
            json!({"method":"turn/started","params":{"threadId":"unrelated","turn":{}}}),
        )
        .await
        .unwrap();
        write(
            &mut events,
            json!({"method":"turn/started","params":{"threadId":ID,"turn":{}}}),
        )
        .await
        .unwrap();
        assert!(
            part(&mut rx)
                .await
                .contains("\"tsunagi_activity\":\"working\"")
        );
        write(&mut events,json!({"method":"item/started","params":{"threadId":ID,"item":{"id":"r","type":"reasoning","summary":["private"]}}})).await.unwrap();
        let activity = part(&mut rx).await;
        assert!(activity.contains("\"tsunagi_activity\":\"thinking\""));
        assert!(!activity.contains("private"));
        for text in ["hel", "lo"] {
            write(&mut events,json!({"method":"item/agentMessage/delta","params":{"threadId":ID,"itemId":"x","delta":text}})).await.unwrap();
            assert!(
                part(&mut rx)
                    .await
                    .contains(&format!("\"content\":\"{text}\""))
            );
        }
        write(&mut events,json!({"method":"item/completed","params":{"threadId":ID,"item":{"id":"x","type":"agentMessage","text":"hello"}}})).await.unwrap();
        write(&mut events,json!({"method":"turn/completed","params":{"threadId":ID,"turn":{"status":"completed"}}})).await.unwrap();
        assert!(part(&mut rx).await.contains("[DONE]"));
        assert_eq!(task.await.unwrap(), "hello");
    }
    #[tokio::test]
    async fn claude_forwards_text_while_the_process_is_still_running() {
        let (client, mut events) = tokio::io::duplex(8192);
        let (tx, mut rx) = mpsc::channel(4);
        let task = tokio::spawn(async move {
            let mut answer = Answer::new(&tx, true);
            let id = claude(&mut BufReader::new(client), &mut answer)
                .await
                .unwrap();
            assert_eq!(id.as_deref(), Some(ID));
            answer.finish().await.unwrap();
            answer.text
        });
        for text in ["per", "fect"] {
            write(
                &mut events,
                json!({"type":"stream_event","event":{"delta":{"type":"text_delta","text":text}}}),
            )
            .await
            .unwrap();
            assert!(
                part(&mut rx)
                    .await
                    .contains(&format!("\"content\":\"{text}\""))
            );
        }
        write(
            &mut events,
            json!({"type":"result","subtype":"success","session_id":ID,"result":"perfect"}),
        )
        .await
        .unwrap();
        assert!(part(&mut rx).await.contains("[DONE]"));
        assert_eq!(task.await.unwrap(), "perfect");
    }
}
