use crate::config::Config;
use crate::event::ToolStatus;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Allow,
    Warn,
    Block,
}

impl Action {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Allow => "allow",
            Action::Warn => "warn",
            Action::Block => "block",
        }
    }
    fn parse(s: &str) -> Self {
        match s {
            "block" => Action::Block,
            "warn" => Action::Warn,
            "allow" => Action::Allow,
            _ => {
                tracing::warn!(action = %s, "unrecognized policy action; treating as allow");
                Action::Allow
            }
        }
    }
}

/// What a rule matches on.
enum RuleMatch {
    Any,
    Classification(ToolStatus),
    HostSuffix(String),
    Subject(String),
}

impl RuleMatch {
    fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        if s == "any" {
            return Some(RuleMatch::Any);
        }
        let (kind, val) = s.split_once(':')?;
        match kind {
            "classification" => match val {
                "approved" => Some(RuleMatch::Classification(ToolStatus::Approved)),
                "shadow" => Some(RuleMatch::Classification(ToolStatus::Shadow)),
                "unknown" => Some(RuleMatch::Classification(ToolStatus::Unknown)),
                _ => None,
            },
            "host" => Some(RuleMatch::HostSuffix(val.to_lowercase())),
            "subject" => Some(RuleMatch::Subject(val.to_string())),
            _ => None,
        }
    }
    fn matches(&self, ctx: &PolicyCtx) -> bool {
        match self {
            RuleMatch::Any => true,
            RuleMatch::Classification(c) => same_status(*c, ctx.classification),
            RuleMatch::HostSuffix(suffix) => {
                let h = ctx.host.trim_end_matches('.').to_lowercase();
                h == *suffix || h.ends_with(&format!(".{suffix}"))
            }
            RuleMatch::Subject(id) => ctx.subject == Some(id.as_str()),
        }
    }
}

fn same_status(a: ToolStatus, b: ToolStatus) -> bool {
    matches!(
        (a, b),
        (ToolStatus::Approved, ToolStatus::Approved)
            | (ToolStatus::Shadow, ToolStatus::Shadow)
            | (ToolStatus::Unknown, ToolStatus::Unknown)
    )
}

struct Rule {
    m: RuleMatch,
    action: Action,
}

/// Evaluation context for one request.
pub struct PolicyCtx<'a> {
    pub host: &'a str,
    pub classification: ToolStatus,
    pub subject: Option<&'a str>,
}

/// Deterministic, in-memory policy: first matching rule wins, else the default.
pub struct PolicyEngine {
    enabled: bool,
    default_action: Action,
    rules: Vec<Rule>,
}

impl PolicyEngine {
    #[must_use]
    pub fn from_config(cfg: &Config) -> Self {
        let rules = cfg
            .policy
            .rules
            .iter()
            .filter_map(|r| {
                let Some(m) = RuleMatch::parse(&r.r#match) else {
                    tracing::warn!(rule = %r.r#match, "skipping unparseable policy rule match");
                    return None;
                };
                Some(Rule {
                    m,
                    action: Action::parse(&r.action),
                })
            })
            .collect();
        Self {
            enabled: cfg.policy.enabled,
            default_action: Action::parse(&cfg.policy.default_action),
            rules,
        }
    }

    #[must_use]
    pub fn evaluate(&self, ctx: &PolicyCtx) -> Action {
        if !self.enabled {
            return Action::Allow;
        }
        self.rules
            .iter()
            .find(|r| r.m.matches(ctx))
            .map_or(self.default_action, |r| r.action)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::event::ToolStatus;

    fn ctx<'a>(host: &'a str, c: ToolStatus, subj: Option<&'a str>) -> PolicyCtx<'a> {
        PolicyCtx {
            host,
            classification: c,
            subject: subj,
        }
    }

    #[test]
    fn default_allows_everything() {
        let e = PolicyEngine::from_config(&Config::default());
        assert_eq!(
            e.evaluate(&ctx("api.anthropic.com", ToolStatus::Approved, None)),
            Action::Allow
        );
    }

    #[test]
    fn rules_match_in_order_first_wins() {
        let mut cfg = Config::default();
        cfg.policy.rules = vec![
            crate::config::PolicyRuleCfg {
                r#match: "classification:shadow".into(),
                action: "block".into(),
            },
            crate::config::PolicyRuleCfg {
                r#match: "host:claude.ai".into(),
                action: "warn".into(),
            },
            crate::config::PolicyRuleCfg {
                r#match: "any".into(),
                action: "warn".into(),
            },
        ];
        let e = PolicyEngine::from_config(&cfg);
        assert_eq!(
            e.evaluate(&ctx("claude.ai", ToolStatus::Shadow, None)),
            Action::Block
        ); // classification wins (first)
        assert_eq!(
            e.evaluate(&ctx("api.anthropic.com", ToolStatus::Approved, None)),
            Action::Warn
        ); // falls to "any"
        assert_eq!(
            e.evaluate(&ctx("sub.claude.ai", ToolStatus::Unknown, None)),
            Action::Warn
        ); // host suffix
    }

    #[test]
    fn parse_known_actions_still_parse_correctly() {
        assert_eq!(Action::parse("allow"), Action::Allow);
        assert_eq!(Action::parse("warn"), Action::Warn);
        assert_eq!(Action::parse("block"), Action::Block);
    }

    #[test]
    fn host_suffix_ignores_trailing_dot() {
        let mut cfg = Config::default();
        cfg.policy.rules = vec![crate::config::PolicyRuleCfg {
            r#match: "host:api.anthropic.com".into(),
            action: "block".into(),
        }];
        let e = PolicyEngine::from_config(&cfg);
        assert_eq!(
            e.evaluate(&ctx("api.anthropic.com.", ToolStatus::Approved, None)),
            Action::Block
        );
        assert_eq!(
            e.evaluate(&ctx("api.anthropic.com", ToolStatus::Approved, None)),
            Action::Block
        );
    }

    #[test]
    fn subject_rule_matches_only_the_named_subject() {
        let mut cfg = Config::default();
        cfg.policy.rules = vec![
            crate::config::PolicyRuleCfg {
                r#match: "subject:alice".into(),
                action: "block".into(),
            },
            crate::config::PolicyRuleCfg {
                r#match: "any".into(),
                action: "warn".into(),
            },
        ];
        let e = PolicyEngine::from_config(&cfg);
        // matches: subject == Some("alice")
        assert_eq!(
            e.evaluate(&ctx(
                "api.anthropic.com",
                ToolStatus::Approved,
                Some("alice")
            )),
            Action::Block
        );
        // does not match: a different subject falls through to "any" (first-match-wins)
        assert_eq!(
            e.evaluate(&ctx("api.anthropic.com", ToolStatus::Approved, Some("bob"))),
            Action::Warn
        );
        // does not match: no subject at all falls through to "any"
        assert_eq!(
            e.evaluate(&ctx("api.anthropic.com", ToolStatus::Approved, None)),
            Action::Warn
        );
    }

    #[test]
    fn disabled_engine_always_allows() {
        let mut cfg = Config::default();
        cfg.policy.enabled = false;
        cfg.policy.rules = vec![crate::config::PolicyRuleCfg {
            r#match: "any".into(),
            action: "block".into(),
        }];
        let e = PolicyEngine::from_config(&cfg);
        assert_eq!(
            e.evaluate(&ctx("x", ToolStatus::Shadow, None)),
            Action::Allow
        );
    }
}
