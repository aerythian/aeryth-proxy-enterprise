use super::Provider;
use crate::usage::{anthropic::AnthropicParser, UsageParser};

pub struct Anthropic {
    base: String,
}

impl Anthropic {
    #[must_use]
    pub fn new(base: String) -> Self {
        Self { base }
    }
}

impl Provider for Anthropic {
    fn id(&self) -> &'static str {
        "anthropic"
    }
    fn matches(&self, host: &str, _path: &str) -> bool {
        // Route strictly on host: matching on path alone (regardless of host)
        // would let an unrecognized host piggy-back on a known path, which is
        // exactly the blind-forwarding the catalog must refuse (global
        // constraint: unrecognized requests -> 404, never sent upstream).
        host.contains("anthropic")
    }
    fn upstream_base(&self) -> &str {
        &self.base
    }
    fn new_parser(&self) -> Box<dyn UsageParser> {
        Box::new(AnthropicParser::new())
    }
}
