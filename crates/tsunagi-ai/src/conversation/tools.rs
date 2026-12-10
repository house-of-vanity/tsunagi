use serde_json::{Value, json};
use std::collections::BTreeMap;

pub(super) fn draw_tool() -> Value {
    json!({"type":"function","function":{"name":"draw","description":"Show a static vector illustration inline in this reply. Use the geometry described in the system message.","parameters":{"type":"object","properties":{
        "width":{"type":"number","minimum":1,"maximum":4096},"height":{"type":"number","minimum":1,"maximum":4096},"alt":{"type":"string"},
        "shapes":{"type":"array","maxItems":tsunagi::config::CHAT_DRAW_SHAPES,"items":{"type":"object","properties":{"type":{"enum":["line","polyline","polygon","rect","ellipse","curve","text"]},
        "points":{"type":"array","items":{"type":"array","items":{"type":"number"}}},"x":{"type":"number"},"y":{"type":"number"},"w":{"type":"number"},"h":{"type":"number"},"text":{"type":"string"},"color":{"type":"string"},"fill":{"type":"string"}},"required":["type"]}}},"required":["width","height","shapes","alt"]}}})
}
#[derive(Default)]
pub(super) struct DrawCalls(BTreeMap<u64, (String, String)>);
impl DrawCalls {
    pub(super) fn drawing(&self) -> bool {
        self.0.values().any(|(name, _)| name == "draw")
    }
    pub(super) fn append(&mut self, delta: &Value) -> Result<(), String> {
        for (i, call) in delta["tool_calls"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            let index = call["index"].as_u64().unwrap_or(i as u64);
            if index >= 8 {
                return Err("Too many inline drawings".into());
            }
            let (name, args) = self.0.entry(index).or_default();
            let suffix = call["function"]["arguments"].as_str().unwrap_or_default();
            if args.len() + suffix.len() > 32 * 1024 {
                return Err("Inline drawing exceeds 32 KiB".into());
            }
            let part = call["function"]["name"].as_str().unwrap_or_default();
            if name.len() + part.len() > 64 {
                return Err("Invalid drawing function".into());
            }
            name.push_str(part);
            args.push_str(suffix);
        }
        Ok(())
    }
    pub(super) fn finish(self) -> Result<String, String> {
        let mut out = String::new();
        for (name, args) in self.0.into_values() {
            if name != "draw" {
                return Err("Unknown presentation tool".into());
            }
            let value: Value = serde_json::from_str(&args).map_err(|_| "Incomplete drawing")?;
            if !value["shapes"]
                .as_array()
                .is_some_and(|s| s.len() <= tsunagi::config::CHAT_DRAW_SHAPES)
            {
                return Err("Invalid drawing geometry".into());
            }
            out.push_str("\n```tsunagi-draw\n");
            out.push_str(&value.to_string());
            out.push_str("\n```\n");
        }
        Ok(out)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn drawing_arguments_may_arrive_in_separate_chunks() {
        let mut calls = DrawCalls::default();
        for (name, s) in [("draw", "{\"shapes\":"), ("", "[]}")] {
            assert!(
                calls
                    .append(
                        &json!({"tool_calls":[{"index":0,"function":{"name":name,"arguments":s}}]})
                    )
                    .is_ok()
            );
        }
        assert!(calls.finish().is_ok_and(|s| s.contains("```tsunagi-draw")));
        assert!(
            DrawCalls::default()
                .append(&json!({"tool_calls":[{"index":999}]}))
                .is_err()
        );
    }
}
