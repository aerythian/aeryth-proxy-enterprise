use super::{push_bounded, Usage, UsageParser};
use serde_json::Value;

pub struct AnthropicParser {
    buf: Vec<u8>,
    acc: Usage,
    seen: bool,
}

impl AnthropicParser {
    #[must_use]
    pub fn new() -> Self {
        Self {
            buf: Vec::new(),
            acc: Usage {
                provider: "anthropic".into(),
                ..Default::default()
            },
            seen: false,
        }
    }

    fn merge(&mut self, v: &Value) {
        // model can be at top-level or under message.
        if let Some(m) = v.get("model").and_then(Value::as_str) {
            self.acc.model = Some(m.to_string());
        }
        if let Some(m) = v
            .get("message")
            .and_then(|x| x.get("model"))
            .and_then(Value::as_str)
        {
            self.acc.model = Some(m.to_string());
        }
        let usages = [
            v.get("usage"),
            v.get("message").and_then(|x| x.get("usage")),
        ];
        for u in usages.into_iter().flatten() {
            let g = |k: &str| u.get(k).and_then(Value::as_u64);
            if let Some(x) = g("input_tokens") {
                self.acc.tokens_in = Some(x);
                self.seen = true;
            }
            if let Some(x) = g("output_tokens") {
                self.acc.tokens_out = Some(x);
                self.seen = true;
            }
            if let Some(x) = g("cache_creation_input_tokens") {
                self.acc.cache_creation = Some(x);
                self.seen = true;
            }
            if let Some(x) = g("cache_read_input_tokens") {
                self.acc.cache_read = Some(x);
                self.seen = true;
            }
        }
    }

    fn parse_sse(&mut self) {
        // Process complete "data:" lines; keep the trailing partial in buf.
        let text = String::from_utf8_lossy(&self.buf).into_owned();
        let mut consumed = 0usize;
        for line in text.split_inclusive('\n') {
            if !line.ends_with('\n') {
                break; // partial line, stop
            }
            consumed += line.len();
            let l = line.trim();
            if let Some(rest) = l.strip_prefix("data:") {
                let payload = rest.trim();
                if payload.is_empty() || payload == "[DONE]" {
                    continue;
                }
                if let Ok(v) = serde_json::from_str::<Value>(payload) {
                    self.merge(&v);
                }
            }
        }
        // Retain the unconsumed tail (partial line) as bytes.
        self.buf = self.buf[consumed.min(self.buf.len())..].to_vec();
    }
}

impl Default for AnthropicParser {
    fn default() -> Self {
        Self::new()
    }
}

impl UsageParser for AnthropicParser {
    fn feed(&mut self, chunk: &[u8]) {
        push_bounded(&mut self.buf, chunk);
        // Detect format from first meaningful byte.
        let first = self.buf.iter().find(|b| !b.is_ascii_whitespace()).copied();
        if first == Some(b'{') {
            // Non-streaming JSON: try to parse the whole buffer; keep buffering until valid.
            if let Ok(v) = serde_json::from_slice::<Value>(&self.buf) {
                self.merge(&v);
            }
        } else {
            self.parse_sse();
        }
    }

    fn usage(&self) -> Option<Usage> {
        if self.seen {
            Some(self.acc.clone())
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::usage::UsageParser;

    #[test]
    fn reads_sse_usage_including_split_chunks() {
        let mut p = AnthropicParser::new();
        // message_start carries input + cache; message_delta carries output.
        let a = b"event: message_start\ndata: {\"message\":{\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":1240,\"cache_read_input_tokens\":1100}}}\n\n";
        let b = b"event: message_delta\ndata: {\"usage\":{\"output_tokens\":380}}\n\n";
        // feed split mid-line to prove reassembly
        p.feed(&a[..30]);
        p.feed(&a[30..]);
        p.feed(b);
        let u = p.usage().expect("usage");
        assert_eq!(u.model.as_deref(), Some("claude-sonnet-4-6"));
        assert_eq!(u.tokens_in, Some(1240));
        assert_eq!(u.cache_read, Some(1100));
        assert_eq!(u.tokens_out, Some(380));
    }

    #[test]
    fn reads_non_streaming_json() {
        let mut p = AnthropicParser::new();
        p.feed(b"{\"model\":\"claude-opus-4\",\"usage\":{\"input_tokens\":5,\"output_tokens\":7}}");
        let u = p.usage().unwrap();
        assert_eq!(u.tokens_in, Some(5));
        assert_eq!(u.tokens_out, Some(7));
    }

    #[test]
    fn no_usage_returns_none() {
        let mut p = AnthropicParser::new();
        p.feed(b"event: ping\ndata: {}\n\n");
        assert!(p.usage().is_none());
    }
}
