pub mod anthropic;
pub mod catalog;

use crate::event::ToolStatus;
use crate::usage::UsageParser;

pub trait Provider: Send + Sync {
    fn id(&self) -> &'static str;
    fn matches(&self, host: &str, path: &str) -> bool;
    fn upstream_base(&self) -> &str;
    fn tool_status(&self) -> ToolStatus {
        ToolStatus::Approved
    }
    fn new_parser(&self) -> Box<dyn UsageParser>;
    fn upstream_url(&self, path: &str) -> String {
        format!("{}{}", self.upstream_base().trim_end_matches('/'), path)
    }
}
