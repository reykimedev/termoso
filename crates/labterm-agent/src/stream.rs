//! Server-sent events of a streamed Messages API response, put back together into the assistant
//! message.
//!
//! Content blocks are kept as JSON objects exactly as the API described them (text, thinking with
//! its signature, tool use, anything newer), because the next request must send them back
//! unchanged: thinking blocks only stay valid when they are replayed as they came.

use serde::Serialize;
use serde_json::{Map, Value};

/// What the page shows while a response streams in.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Delta {
    /// Text for content block `index`.
    Text { index: usize, text: String },
    /// Summarized thinking for content block `index`.
    Thinking { index: usize, text: String },
    /// A tool call started; its input follows.
    ToolStart {
        index: usize,
        id: String,
        name: String,
    },
    /// Usage so far (input from the start of the message, output at the end).
    Usage(Usage),
}

/// Token counts the API reports for one response.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Usage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_input_tokens: u64,
    pub cache_creation_input_tokens: u64,
}

impl Usage {
    fn merge(&mut self, v: &Value) {
        let get = |k: &str| v.get(k).and_then(Value::as_u64);
        if let Some(n) = get("input_tokens") {
            self.input_tokens = n;
        }
        if let Some(n) = get("output_tokens") {
            self.output_tokens = n;
        }
        if let Some(n) = get("cache_read_input_tokens") {
            self.cache_read_input_tokens = n;
        }
        if let Some(n) = get("cache_creation_input_tokens") {
            self.cache_creation_input_tokens = n;
        }
    }
}

/// A complete assistant message.
#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    /// Content blocks in order, ready to be sent back.
    pub content: Vec<Value>,
    /// `end_turn`, `tool_use`, `max_tokens`, `refusal`, ...
    pub stop_reason: Option<String>,
    /// Refusal category, when the API declined.
    pub refusal_category: Option<String>,
    pub usage: Usage,
    /// Tool inputs that were not valid JSON, by tool use id, with the raw text.
    pub bad_inputs: Vec<(String, String)>,
}

/// An error the API sent inside the stream (`overloaded_error`, ...).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StreamError {
    pub kind: String,
    pub message: String,
}

impl std::fmt::Display for StreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.kind, self.message)
    }
}

/// Upper bound on what one response may hold (64 MiB of text). A stream that grows past it is
/// broken or hostile; it ends with an error instead of eating the device's memory.
const MAX_BYTES: usize = 64 << 20;

/// Feeds on the raw bytes of the response body.
#[derive(Debug, Default)]
pub struct Assembler {
    line: Vec<u8>,
    data: String,
    blocks: Vec<Value>,
    /// Partial JSON of tool inputs, by block index.
    inputs: Vec<(usize, String)>,
    /// Tool inputs that did not parse: (tool use id, raw text).
    bad: Vec<(String, String)>,
    stop_reason: Option<String>,
    refusal_category: Option<String>,
    usage: Usage,
    done: bool,
    total: usize,
}

impl Assembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// True once `message_stop` arrived.
    pub fn is_done(&self) -> bool {
        self.done
    }

    /// Feed the next chunk of the body. Returns what to show; an error event or a malformed
    /// stream ends the response with `Err`.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<Delta>, StreamError> {
        self.total += chunk.len();
        if self.total > MAX_BYTES {
            return Err(bad("response too large"));
        }
        let mut out = Vec::new();
        for &b in chunk {
            if b != b'\n' {
                self.line.push(b);
                continue;
            }
            let mut line = std::mem::take(&mut self.line);
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            if line.is_empty() {
                // End of one event.
                let data = std::mem::take(&mut self.data);
                if !data.is_empty() {
                    self.event(&data, &mut out)?;
                }
            } else if let Some(rest) = line.strip_prefix(b"data:") {
                let rest = rest.strip_prefix(b" ").unwrap_or(rest);
                if !self.data.is_empty() {
                    self.data.push('\n');
                }
                self.data.push_str(&String::from_utf8_lossy(rest));
            }
            // `event:`, `id:`, comments: the JSON carries its own type.
        }
        Ok(out)
    }

    fn event(&mut self, data: &str, out: &mut Vec<Delta>) -> Result<(), StreamError> {
        let v: Value = serde_json::from_str(data).map_err(|e| bad(&format!("bad event: {e}")))?;
        let index = || {
            v.get("index")
                .and_then(Value::as_u64)
                .map(|i| i as usize)
                .ok_or_else(|| bad("event without index"))
        };
        match v.get("type").and_then(Value::as_str).unwrap_or("") {
            "message_start" => {
                if let Some(u) = v.pointer("/message/usage") {
                    self.usage.merge(u);
                    out.push(Delta::Usage(self.usage));
                }
            }
            "content_block_start" => {
                let i = index()?;
                let block = v
                    .get("content_block")
                    .cloned()
                    .filter(Value::is_object)
                    .ok_or_else(|| bad("block without content"))?;
                if i != self.blocks.len() {
                    return Err(bad("blocks out of order"));
                }
                if block.get("type").and_then(Value::as_str) == Some("tool_use") {
                    let id = str_of(&block, "id");
                    let name = str_of(&block, "name");
                    self.inputs.push((i, String::new()));
                    out.push(Delta::ToolStart { index: i, id, name });
                }
                self.blocks.push(block);
            }
            "content_block_delta" => {
                let i = index()?;
                let delta = v.get("delta").ok_or_else(|| bad("delta missing"))?;
                let block = self
                    .blocks
                    .get_mut(i)
                    .and_then(Value::as_object_mut)
                    .ok_or_else(|| bad("delta for unknown block"))?;
                match delta.get("type").and_then(Value::as_str).unwrap_or("") {
                    "text_delta" => {
                        let t = str_of(delta, "text");
                        append(block, "text", &t);
                        out.push(Delta::Text { index: i, text: t });
                    }
                    "thinking_delta" => {
                        let t = str_of(delta, "thinking");
                        append(block, "thinking", &t);
                        out.push(Delta::Thinking { index: i, text: t });
                    }
                    "signature_delta" => {
                        let s = str_of(delta, "signature");
                        append(block, "signature", &s);
                    }
                    "input_json_delta" => {
                        let part = str_of(delta, "partial_json");
                        match self.inputs.iter_mut().find(|(j, _)| *j == i) {
                            Some((_, buf)) => buf.push_str(&part),
                            None => return Err(bad("input for a block that is no tool call")),
                        }
                    }
                    // Citations and newer delta kinds: nothing to show, and the block start
                    // already holds what is needed.
                    _ => {}
                }
            }
            "content_block_stop" => {
                let i = index()?;
                if let Some(pos) = self.inputs.iter().position(|(j, _)| *j == i) {
                    let (_, raw) = self.inputs.remove(pos);
                    let block = self
                        .blocks
                        .get_mut(i)
                        .and_then(Value::as_object_mut)
                        .ok_or_else(|| bad("stop for unknown block"))?;
                    let input = if raw.trim().is_empty() {
                        Ok(Value::Object(Map::new()))
                    } else {
                        serde_json::from_str::<Value>(&raw)
                    };
                    match input {
                        Ok(input) if input.is_object() => {
                            block.insert("input".into(), input);
                        }
                        _ => {
                            // Kept as an empty object so the message stays valid to send back;
                            // the raw text goes back to the model as an error result.
                            block.insert("input".into(), Value::Object(Map::new()));
                            let id = block
                                .get("id")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            self.bad.push((id, raw));
                        }
                    }
                }
            }
            "message_delta" => {
                if let Some(r) = v.pointer("/delta/stop_reason").and_then(Value::as_str) {
                    self.stop_reason = Some(r.to_string());
                }
                if let Some(c) = v
                    .pointer("/delta/stop_details/category")
                    .and_then(Value::as_str)
                {
                    self.refusal_category = Some(c.to_string());
                }
                if let Some(u) = v.get("usage") {
                    self.usage.merge(u);
                    out.push(Delta::Usage(self.usage));
                }
            }
            "message_stop" => self.done = true,
            "error" => {
                return Err(StreamError {
                    kind: v
                        .pointer("/error/type")
                        .and_then(Value::as_str)
                        .unwrap_or("error")
                        .to_string(),
                    message: v
                        .pointer("/error/message")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                });
            }
            // `ping` and anything newer.
            _ => {}
        }
        Ok(())
    }

    /// The finished message. Fails when the stream ended before `message_stop`.
    pub fn finish(self) -> Result<Message, StreamError> {
        if !self.done {
            return Err(bad("the response ended early"));
        }
        if !self.inputs.is_empty() {
            return Err(bad("a tool call never finished"));
        }
        Ok(Message {
            content: self.blocks,
            stop_reason: self.stop_reason,
            refusal_category: self.refusal_category,
            usage: self.usage,
            bad_inputs: self.bad,
        })
    }
}

fn bad(m: &str) -> StreamError {
    StreamError {
        kind: "stream".into(),
        message: m.into(),
    }
}

fn str_of(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("").to_string()
}

fn append(block: &mut Map<String, Value>, key: &str, s: &str) {
    match block.get_mut(key) {
        Some(Value::String(cur)) => cur.push_str(s),
        _ => {
            block.insert(key.into(), Value::String(s.to_string()));
        }
    }
}

/// Error body of a failed HTTP request (`{"type":"error","error":{...}}`), as a short message.
pub fn http_error(status: u16, body: &str) -> StreamError {
    let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    let kind = v
        .pointer("/error/type")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| format!("http_{status}"));
    let message = v
        .pointer("/error/message")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| body.chars().take(300).collect());
    StreamError { kind, message }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sse(events: &[&str]) -> Vec<u8> {
        let mut s = String::new();
        for e in events {
            let ty = serde_json::from_str::<Value>(e).unwrap()["type"]
                .as_str()
                .unwrap()
                .to_string();
            s.push_str(&format!("event: {ty}\r\ndata: {e}\r\n\r\n"));
        }
        s.into_bytes()
    }

    const TOOL_TURN: &[&str] = &[
        r#"{"type":"message_start","message":{"id":"msg_1","usage":{"input_tokens":120,"output_tokens":1,"cache_read_input_tokens":100}}}"#,
        r#"{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}"#,
        r#"{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"Look "}}"#,
        r#"{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"first."}}"#,
        r#"{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"c2ln"}}"#,
        r#"{"type":"content_block_stop","index":0}"#,
        r#"{"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}"#,
        r#"{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Listing."}}"#,
        r#"{"type":"content_block_stop","index":1}"#,
        r#"{"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"toolu_1","name":"list_dir","input":{}}}"#,
        r#"{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\"pa"}}"#,
        r#"{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"th\": \"src\"}"}}"#,
        r#"{"type":"content_block_stop","index":2}"#,
        r#"{"type":"ping"}"#,
        r#"{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":42}}"#,
        r#"{"type":"message_stop"}"#,
    ];

    #[test]
    fn assembles_thinking_text_and_tool_use() {
        let body = sse(TOOL_TURN);
        let mut a = Assembler::new();
        let mut deltas = Vec::new();
        // Byte by byte: chunk borders may fall anywhere, also inside UTF-8 and CRLF.
        for b in body.chunks(1) {
            deltas.extend(a.push(b).unwrap());
        }
        let m = a.finish().unwrap();
        assert_eq!(m.stop_reason.as_deref(), Some("tool_use"));
        assert_eq!(m.content.len(), 3);
        assert_eq!(m.content[0]["thinking"], "Look first.");
        assert_eq!(m.content[0]["signature"], "c2ln");
        assert_eq!(m.content[1]["text"], "Listing.");
        assert_eq!(m.content[2]["input"], serde_json::json!({"path": "src"}));
        assert_eq!(m.usage.input_tokens, 120);
        assert_eq!(m.usage.output_tokens, 42);
        assert_eq!(m.usage.cache_read_input_tokens, 100);
        assert!(m.bad_inputs.is_empty());
        assert!(deltas.contains(&Delta::ToolStart {
            index: 2,
            id: "toolu_1".into(),
            name: "list_dir".into()
        }));
        assert!(deltas.contains(&Delta::Text {
            index: 1,
            text: "Listing.".into()
        }));
    }

    #[test]
    fn utf8_split_across_chunks_survives() {
        let body = sse(&[
            r#"{"type":"message_start","message":{"usage":{"input_tokens":1}}}"#,
            r#"{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}"#,
            r#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Grüezi ✓"}}"#,
            r#"{"type":"content_block_stop","index":0}"#,
            r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":3}}"#,
            r#"{"type":"message_stop"}"#,
        ]);
        let mut a = Assembler::new();
        for b in body.chunks(3) {
            a.push(b).unwrap();
        }
        assert_eq!(a.finish().unwrap().content[0]["text"], "Grüezi ✓");
    }

    #[test]
    fn bad_tool_json_is_reported_not_run() {
        let body = sse(&[
            r#"{"type":"message_start","message":{"usage":{"input_tokens":1}}}"#,
            r#"{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_9","name":"read_file","input":{}}}"#,
            r#"{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"path\": \"a"}}"#,
            r#"{"type":"content_block_stop","index":0}"#,
            r#"{"type":"message_delta","delta":{"stop_reason":"max_tokens"},"usage":{"output_tokens":3}}"#,
            r#"{"type":"message_stop"}"#,
        ]);
        let mut a = Assembler::new();
        a.push(&body).unwrap();
        let m = a.finish().unwrap();
        assert_eq!(m.content[0]["input"], serde_json::json!({}));
        assert_eq!(
            m.bad_inputs,
            vec![("toolu_9".into(), "{\"path\": \"a".into())]
        );
    }

    #[test]
    fn error_event_and_early_end() {
        let mut a = Assembler::new();
        let e = a
            .push(&sse(&[
                r#"{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}"#,
            ]))
            .unwrap_err();
        assert_eq!(e.kind, "overloaded_error");

        let mut a = Assembler::new();
        a.push(&sse(&[TOOL_TURN[0], TOOL_TURN[1]])).unwrap();
        assert!(a.finish().is_err());
    }

    #[test]
    fn refusal_category_is_kept() {
        let mut a = Assembler::new();
        a.push(&sse(&[
            r#"{"type":"message_start","message":{"usage":{"input_tokens":1}}}"#,
            r#"{"type":"message_delta","delta":{"stop_reason":"refusal","stop_details":{"type":"refusal","category":"cyber"}},"usage":{"output_tokens":0}}"#,
            r#"{"type":"message_stop"}"#,
        ]))
        .unwrap();
        let m = a.finish().unwrap();
        assert_eq!(m.stop_reason.as_deref(), Some("refusal"));
        assert_eq!(m.refusal_category.as_deref(), Some("cyber"));
    }

    #[test]
    fn http_errors_read_the_api_body() {
        let e = http_error(
            401,
            r#"{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}"#,
        );
        assert_eq!(e.kind, "authentication_error");
        assert_eq!(http_error(502, "<html>").kind, "http_502");
    }
}
