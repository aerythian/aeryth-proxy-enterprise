use crate::config::Config;
use crate::event::UsageEvent;

/// Per-request context handed to cold-path module hooks.
pub struct RequestCtx {
    pub host: String,
    pub app_source: Option<String>,
    pub subject_id: Option<String>,
}

/// A pluggable capability. This slice only uses the cold-path measure hook.
/// Future capabilities (identity, shadow, reroute) register here behind
/// `#[cfg(feature = "...")]` — one line each, no handler changes (open/closed).
pub trait Module: Send + Sync {
    fn name(&self) -> &'static str;
    fn on_measure(&self, ev: &mut UsageEvent, ctx: &RequestCtx);
}

/// Always-on: stamps context (subject, app-source) onto the event.
struct UsageMeasureModule;
impl Module for UsageMeasureModule {
    fn name(&self) -> &'static str {
        "usage-measure"
    }
    fn on_measure(&self, ev: &mut UsageEvent, ctx: &RequestCtx) {
        if ev.subject_id.is_none() {
            ev.subject_id.clone_from(&ctx.subject_id);
        }
        if ev.app_source.is_none() {
            ev.app_source.clone_from(&ctx.app_source);
        }
    }
}

pub struct Registry {
    modules: Vec<Box<dyn Module>>,
}

impl Registry {
    /// Single wiring point (like `AppState::from_config`). `cfg!(feature=...)` will
    /// gate future modules; `retain()` would drop runtime-disabled ones.
    #[must_use]
    pub fn from_config(_cfg: &Config) -> Self {
        let modules: Vec<Box<dyn Module>> = vec![Box::new(UsageMeasureModule)];
        // Future: #[cfg(feature = "shadow")] modules.push(Box::new(ShadowAiModule::new()));
        Self { modules }
    }

    pub fn on_measure(&self, ev: &mut UsageEvent, ctx: &RequestCtx) {
        for m in &self.modules {
            m.on_measure(ev, ctx);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::event::{ToolStatus, UsageEvent};

    #[test]
    fn registry_runs_measure_hook_and_sets_subject() {
        let reg = Registry::from_config(&Config::default());
        let mut ev = UsageEvent {
            ts: 1,
            host: "api.anthropic.com".into(),
            tool_status: ToolStatus::Approved,
            provider: None,
            model: None,
            tokens_in: None,
            tokens_out: None,
            cache_creation: None,
            cache_read: None,
            latency_ms: None,
            app_source: None,
            conversation_id: None,
            id: None,
            subject_id: None,
            reroute_action: None,
            is_sensitive: None,
        };
        let ctx = RequestCtx {
            host: "api.anthropic.com".into(),
            app_source: Some("cc".into()),
            subject_id: Some("subj-1".into()),
        };
        reg.on_measure(&mut ev, &ctx);
        assert_eq!(ev.subject_id.as_deref(), Some("subj-1"));
        assert_eq!(ev.app_source.as_deref(), Some("cc"));
    }
}
