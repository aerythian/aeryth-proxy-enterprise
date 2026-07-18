use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ToolStatus {
    Approved,
    Shadow,
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UsageEvent {
    pub ts: i64,
    pub host: String,
    pub tool_status: ToolStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tokens_in: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tokens_out: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_creation: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_read: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reroute_action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_sensitive: Option<bool>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_camel_case_and_skips_none() {
        let ev = UsageEvent {
            ts: 1_750_327_200_000,
            host: "api.anthropic.com".into(),
            tool_status: ToolStatus::Approved,
            provider: Some("anthropic".into()),
            model: Some("claude-sonnet-4-6".into()),
            tokens_in: Some(1240),
            tokens_out: Some(380),
            cache_creation: Some(0),
            cache_read: Some(1100),
            latency_ms: Some(920),
            app_source: Some("claude-code".into()),
            conversation_id: None,
            id: None,
            subject_id: None,
            reroute_action: None,
            is_sensitive: None,
        };
        let j = serde_json::to_value(&ev).unwrap();
        assert_eq!(j["toolStatus"], "approved");
        assert_eq!(j["tokensIn"], 1240);
        assert_eq!(j["cacheRead"], 1100);
        assert!(j.get("conversationId").is_none());
        assert!(j.get("subjectId").is_none());
        assert!(j.get("rerouteAction").is_none());
        assert!(j.get("isSensitive").is_none());
    }

    #[test]
    fn serializes_is_sensitive_when_present() {
        let mut ev = super::UsageEvent {
            ts: 1,
            host: "h".into(),
            tool_status: super::ToolStatus::Approved,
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
            is_sensitive: Some(true),
        };
        let j = serde_json::to_value(&ev).unwrap();
        assert_eq!(j["isSensitive"], true);
        ev.is_sensitive = None;
        let j = serde_json::to_value(&ev).unwrap();
        assert!(j.get("isSensitive").is_none());
    }

    #[test]
    fn serializes_reroute_action() {
        let mut ev = super::UsageEvent {
            ts: 1,
            host: "h".into(),
            tool_status: super::ToolStatus::Shadow,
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
            reroute_action: Some("block".into()),
            is_sensitive: None,
        };
        let j = serde_json::to_value(&ev).unwrap();
        assert_eq!(j["rerouteAction"], "block");
        ev.reroute_action = None;
        let j = serde_json::to_value(&ev).unwrap();
        assert!(j.get("rerouteAction").is_none());
    }
}
