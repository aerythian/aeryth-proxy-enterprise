use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct Config {
    pub port: u16,
    /// Interface to bind the listener to. Default `"127.0.0.1"` (safe,
    /// loopback-only); a fleet deployment that needs to accept connections
    /// from other hosts (e.g. the forward-proxy/MITM/Kerberos feature set)
    /// must set this explicitly (`bind = "0.0.0.0"` or a specific interface
    /// address), via the top-level `bind` config file key or `AERYTH_BIND`.
    pub bind: String,
    pub anthropic_upstream: String,
    pub ingest: Option<IngestConfig>,
    pub mode_poll_secs: u64,
    pub identity: IdentityConfig,
    pub shadow: ShadowConfig,
    pub connect_allowed_ports: Vec<u16>,
    /// Upper bound on simultaneously-open CONNECT tunnels (anti-DoS). A new
    /// CONNECT is refused with `503` once this many tunnels are live.
    pub max_connect_tunnels: usize,
    /// Default-deny CONNECT destinations that resolve to a loopback,
    /// private, link-local, unspecified, or broadcast address (anti-SSRF).
    pub connect_block_reserved: bool,
    pub policy: PolicyConfig,
    pub mitm: MitmConfig,
    pub content: ContentConfig,
}

/// Content-capture (DLP/article-9) config: whether captured prompt content is
/// shipped to the encrypted content channel at all (runtime toggle, not a
/// Cargo feature — capture is dependency-free), and the bound on how many
/// bytes of the body are scanned/captured. OFF by default — this is an
/// opt-in capability distinct from analytics-only ingestion, gated further at
/// call sites by backend `mode == full` and an approved provider.
#[derive(Debug, Clone)]
pub struct ContentConfig {
    pub enabled: bool,
    pub max_capture_bytes: usize,
}

impl Default for ContentConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_capture_bytes: 262_144,
        }
    }
}

/// Content-governance (MITM) config: whether the on-the-fly TLS interception
/// capability is enabled at runtime (always present in `Config` regardless of
/// the `mitm` Cargo feature, so config parses either way), and where the
/// private CA (cert + key) is persisted. OFF by default — this is a heavy,
/// opt-in capability distinct from the dependency-free runtime toggles
/// (shadow, policy).
#[derive(Debug, Clone)]
pub struct MitmConfig {
    pub enabled: bool,
    pub ca_dir: String,
}

impl Default for MitmConfig {
    fn default() -> Self {
        let ca_dir = dirs::home_dir().map_or_else(
            || ".aeryth/ca".to_string(),
            |h| h.join(".aeryth").join("ca").to_string_lossy().into_owned(),
        );
        Self {
            enabled: false,
            ca_dir,
        }
    }
}

/// Policy/re-routing engine config: whether it evaluates requests at all
/// (runtime toggle, not a Cargo feature — the engine is dependency-free), the
/// action taken when no rule matches, and the ordered rule list (first match
/// wins).
#[derive(Debug, Clone)]
pub struct PolicyConfig {
    pub enabled: bool,
    pub default_action: String,
    pub rules: Vec<PolicyRuleCfg>,
}

/// A single policy rule: what it matches (`"classification:<status>"`,
/// `"host:<suffix>"`, `"subject:<id>"`, or `"any"`) and the action to take
/// (`"allow"|"warn"|"block"`).
#[derive(Debug, Clone, serde::Deserialize)]
pub struct PolicyRuleCfg {
    pub r#match: String,
    pub action: String,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            default_action: "allow".into(),
            rules: Vec::new(),
        }
    }
}

/// Shadow-AI classification config: whether the CONNECT ingress classifies
/// tunnelled destinations at all (runtime toggle, not a Cargo feature — see
/// the modularity doctrine), and the host lists used to classify them (matched
/// on the domain boundary, not a raw substring — see `shadow::host_matches`).
#[derive(Debug, Clone)]
pub struct ShadowConfig {
    pub enabled: bool,
    pub approved_hosts: Vec<String>,
    pub shadow_hosts: Vec<String>,
}

impl Default for ShadowConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            approved_hosts: [
                "api.anthropic.com",
                "api.openai.com",
                "generativelanguage.googleapis.com",
                "openrouter.ai",
                "openai.azure.com",
            ]
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
            shadow_hosts: [
                "chat.openai.com",
                "chatgpt.com",
                "claude.ai",
                "gemini.google.com",
                "perplexity.ai",
                "copilot.microsoft.com",
                "poe.com",
                "character.ai",
            ]
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        }
    }
}

/// Safe-by-default bind address: loopback only. Fleet deployments that need
/// to accept connections from other hosts must opt in explicitly (see
/// `Config::bind`).
fn default_bind() -> String {
    "127.0.0.1".to_string()
}

fn default_connect_ports() -> Vec<u16> {
    vec![443]
}

fn default_max_connect_tunnels() -> usize {
    512
}

#[derive(Debug, Clone)]
pub struct IngestConfig {
    pub base_url: String, // e.g. https://ingest.aeryth.com/v1
    pub account: String,
    pub key_id: String,
    pub secret: String,
}

/// Identity resolution config: which resolvers run, in what order, and how
/// each is parameterized. See `crate::identity` for the resolvers themselves.
#[derive(Debug, Clone)]
pub struct IdentityConfig {
    /// Precedence, subset of {"header","ip","ldap"}; default `["header","ip"]`.
    pub order: Vec<String>,
    /// Header name trusted as the subject id (e.g. injected by an upstream
    /// network auth layer). Default `"x-user-id"`.
    pub trusted_header: String,
    /// CIDR -> subject mappings; parsed into `IpNet` at chain-build time.
    pub ip_rules: Vec<IpRule>,
    pub ldap: Option<LdapConfig>,
    pub kerberos: Option<KerberosConfig>,
}

/// A single CIDR-to-subject mapping for the IP/subnet resolver.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct IpRule {
    pub cidr: String,
    pub subject: String,
}

/// LDAP directory lookup config for the (feature-gated) LDAP resolver.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct LdapConfig {
    pub url: String,
    #[serde(default)]
    pub bind_dn: Option<String>,
    #[serde(default)]
    pub bind_password: Option<String>,
    pub base_dn: String,
    pub filter: String,
    pub attribute: String,
    /// `"header:<name>"` or `"ip"`.
    pub key_source: String,
    #[serde(default = "default_ldap_cache_ttl_secs")]
    pub cache_ttl_secs: u64,
}

fn default_ldap_cache_ttl_secs() -> u64 {
    300
}

/// Kerberos/SPNEGO acceptor config for the (feature-gated) Kerberos resolver.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct KerberosConfig {
    /// Service principal, e.g. `"HTTP/proxy.corp.example@CORP.EXAMPLE"`;
    /// `None` => the acceptor uses the default identity from the keytab.
    #[serde(default)]
    pub spn: Option<String>,
    /// Path to the service keytab; `None` => system default (`KRB5_KTNAME`).
    #[serde(default)]
    pub keytab: Option<String>,
}

impl Default for IdentityConfig {
    fn default() -> Self {
        Self {
            order: vec!["header".to_string(), "ip".to_string()],
            trusted_header: "x-user-id".to_string(),
            ip_rules: Vec::new(),
            ldap: None,
            kerberos: None,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            port: 8080,
            bind: default_bind(),
            anthropic_upstream: "https://api.anthropic.com".to_string(),
            ingest: None,
            mode_poll_secs: 3,
            identity: IdentityConfig::default(),
            shadow: ShadowConfig::default(),
            connect_allowed_ports: default_connect_ports(),
            max_connect_tunnels: default_max_connect_tunnels(),
            connect_block_reserved: true,
            policy: PolicyConfig::default(),
            mitm: MitmConfig::default(),
            content: ContentConfig::default(),
        }
    }
}

/// Only https, or http to localhost, may carry a secret.
///
/// Parses the URL properly (rather than splitting on punctuation) so that
/// userinfo tricks (`http://localhost:3000@evil.com`) and empty-host forms
/// (`https:///path`) can't smuggle a secret to an untrusted host.
#[must_use]
pub fn is_tls_safe(url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(url) else {
        return false;
    };
    // Reject any embedded credentials — they'd mean the "host" a naive
    // parser reads isn't the host the request is actually sent to.
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    if host.is_empty() {
        return false;
    }
    match parsed.scheme() {
        "https" => true,
        // `Url::host_str` keeps the brackets on IPv6 literals (e.g. "[::1]").
        "http" => matches!(host, "localhost" | "127.0.0.1" | "[::1]"),
        _ => false,
    }
}

fn env_map() -> HashMap<String, String> {
    std::env::vars().collect()
}

#[derive(serde::Deserialize, Default)]
struct FileConfig {
    port: Option<u16>,
    bind: Option<String>,
    upstream: Option<String>,
    ingest_url: Option<String>,
    ingest_account: Option<String>,
    ingest_key_id: Option<String>,
    ingest_secret: Option<String>,
    mode_poll_secs: Option<u64>,
    #[serde(default)]
    identity: FileIdentity,
    #[serde(default)]
    shadow: FileShadow,
    #[serde(default)]
    connect_allowed_ports: Option<Vec<u16>>,
    #[serde(default)]
    max_connect_tunnels: Option<usize>,
    #[serde(default)]
    connect_block_reserved: Option<bool>,
    #[serde(default)]
    policy: FilePolicy,
    #[serde(default)]
    mitm: FileMitm,
    #[serde(default)]
    content: FileContent,
}

#[derive(serde::Deserialize, Default)]
struct FileMitm {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    ca_dir: Option<String>,
}

#[derive(serde::Deserialize, Default)]
struct FileContent {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    max_capture_bytes: Option<usize>,
}

#[derive(serde::Deserialize, Default)]
struct FilePolicy {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    default_action: Option<String>,
    #[serde(default)]
    rules: Vec<PolicyRuleCfg>,
}

#[derive(serde::Deserialize, Default)]
struct FileShadow {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    approved_hosts: Option<Vec<String>>,
    #[serde(default)]
    shadow_hosts: Option<Vec<String>>,
}

#[derive(serde::Deserialize, Default)]
struct FileIdentity {
    #[serde(default)]
    order: Option<Vec<String>>,
    #[serde(default)]
    trusted_header: Option<String>,
    #[serde(default)]
    ip_rules: Vec<IpRule>,
    #[serde(default)]
    ldap: Option<LdapConfig>,
    #[serde(default)]
    kerberos: Option<KerberosConfig>,
}

impl Config {
    /// Loads config from defaults, then `~/.aeryth/config.toml` (or
    /// `AERYTH_CONFIG`), then environment variables, in that precedence.
    ///
    /// # Errors
    ///
    /// Returns an error if the config file exists but cannot be read or
    /// parsed, if a numeric env var fails to parse, or if the resolved
    /// upstream URL is not TLS-safe (see [`is_tls_safe`]).
    pub fn load() -> anyhow::Result<Self> {
        let path = std::env::var("AERYTH_CONFIG")
            .ok()
            .map(std::path::PathBuf::from)
            .or_else(|| dirs::home_dir().map(|h| h.join(".aeryth").join("config.toml")));
        let file = match &path {
            Some(p) if p.exists() => toml::from_str::<FileConfig>(&std::fs::read_to_string(p)?)?,
            _ => FileConfig::default(),
        };
        Self::from_sources(Some(file), &env_map())
    }

    fn from_sources(
        file: Option<FileConfig>,
        env: &HashMap<String, String>,
    ) -> anyhow::Result<Self> {
        let mut cfg = Config::default();
        if let Some(f) = file {
            if let Some(v) = f.port {
                cfg.port = v;
            }
            if let Some(v) = f.bind {
                cfg.bind = v;
            }
            if let Some(v) = f.upstream {
                cfg.anthropic_upstream = v;
            }
            if let Some(v) = f.mode_poll_secs {
                cfg.mode_poll_secs = v;
            }
            cfg.ingest = build_ingest(
                f.ingest_url,
                f.ingest_account,
                f.ingest_key_id,
                f.ingest_secret,
            );
            if let Some(o) = f.identity.order {
                cfg.identity.order = o;
            }
            if let Some(h) = f.identity.trusted_header {
                cfg.identity.trusted_header = h;
            }
            if !f.identity.ip_rules.is_empty() {
                cfg.identity.ip_rules = f.identity.ip_rules;
            }
            if f.identity.ldap.is_some() {
                cfg.identity.ldap = f.identity.ldap;
            }
            if f.identity.kerberos.is_some() {
                cfg.identity.kerberos = f.identity.kerberos;
            }
            if let Some(e) = f.shadow.enabled {
                cfg.shadow.enabled = e;
            }
            if let Some(a) = f.shadow.approved_hosts {
                cfg.shadow.approved_hosts = a;
            }
            if let Some(s) = f.shadow.shadow_hosts {
                cfg.shadow.shadow_hosts = s;
            }
            if let Some(p) = f.connect_allowed_ports {
                cfg.connect_allowed_ports = p;
            }
            if let Some(m) = f.max_connect_tunnels {
                cfg.max_connect_tunnels = m;
            }
            if let Some(b) = f.connect_block_reserved {
                cfg.connect_block_reserved = b;
            }
            if let Some(e) = f.policy.enabled {
                cfg.policy.enabled = e;
            }
            if let Some(a) = f.policy.default_action {
                cfg.policy.default_action = a;
            }
            if !f.policy.rules.is_empty() {
                cfg.policy.rules = f.policy.rules;
            }
            apply_file_mitm(&mut cfg.mitm, f.mitm);
            apply_file_content(&mut cfg.content, &f.content);
        }
        if let Some(v) = env.get("PROXY_PORT").or_else(|| env.get("AERYTH_PORT")) {
            cfg.port = v.parse()?;
        }
        if let Some(v) = env.get("AERYTH_BIND") {
            v.clone_into(&mut cfg.bind);
        }
        if let Some(v) = env.get("AERYTH_UPSTREAM") {
            v.clone_into(&mut cfg.anthropic_upstream);
        }
        if let Some(v) = env.get("AERYTH_MODE_POLL_SECS") {
            cfg.mode_poll_secs = v.parse()?;
        }
        let ienv = build_ingest(
            env.get("AERYTH_INGEST_URL").cloned(),
            env.get("AERYTH_INGEST_ACCOUNT").cloned(),
            env.get("AERYTH_INGEST_KEY_ID").cloned(),
            env.get("AERYTH_INGEST_SECRET").cloned(),
        );
        if ienv.is_some() {
            cfg.ingest = ienv;
        }
        if let Some(v) = env.get("AERYTH_TRUSTED_HEADER") {
            v.clone_into(&mut cfg.identity.trusted_header);
        }
        apply_bool_env_toggles(&mut cfg, env);

        // Guardrails: an unsafe upstream is fatal; an unsafe ingest URL is disabled.
        if !is_tls_safe(&cfg.anthropic_upstream) {
            anyhow::bail!("insecure upstream URL refused: {}", cfg.anthropic_upstream);
        }
        if let Some(i) = &cfg.ingest {
            if !is_tls_safe(&i.base_url) {
                tracing::warn!(url = %i.base_url, "insecure ingestion URL — ingestion disabled");
                cfg.ingest = None;
            }
        }
        Ok(cfg)
    }
}

/// Folds a parsed `[mitm]` file section onto the (default-seeded) config.
fn apply_file_mitm(mitm: &mut MitmConfig, file: FileMitm) {
    if let Some(e) = file.enabled {
        mitm.enabled = e;
    }
    if let Some(d) = file.ca_dir {
        mitm.ca_dir = d;
    }
}

/// Folds a parsed `[content]` file section onto the (default-seeded) config.
fn apply_file_content(content: &mut ContentConfig, file: &FileContent) {
    if let Some(e) = file.enabled {
        content.enabled = e;
    }
    if let Some(b) = file.max_capture_bytes {
        content.max_capture_bytes = b;
    }
}

/// Folds the shared "off/on via env" toggles (a truthy string other than
/// `"false"`/`"0"` enables the capability) for every runtime-toggle config
/// section. Kept out of `from_sources` purely to stay under the function
/// length lint.
fn apply_bool_env_toggles(cfg: &mut Config, env: &HashMap<String, String>) {
    if let Some(v) = env.get("AERYTH_SHADOW_ENABLED") {
        cfg.shadow.enabled = v != "false" && v != "0";
    }
    if let Some(v) = env.get("AERYTH_POLICY_ENABLED") {
        cfg.policy.enabled = v != "false" && v != "0";
    }
    if let Some(v) = env.get("AERYTH_MITM_ENABLED") {
        cfg.mitm.enabled = v != "false" && v != "0";
    }
    if let Some(v) = env.get("AERYTH_CONTENT_ENABLED") {
        cfg.content.enabled = v != "false" && v != "0";
    }
}

fn build_ingest(
    url: Option<String>,
    account: Option<String>,
    key_id: Option<String>,
    secret: Option<String>,
) -> Option<IngestConfig> {
    match (url, account, key_id, secret) {
        (Some(base_url), Some(account), Some(key_id), Some(secret)) => Some(IngestConfig {
            base_url,
            account,
            key_id,
            secret,
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    // `from_sources` reads process-global env vars; the default test harness
    // runs tests on multiple threads, so any test that sets/removes an env
    // var must serialize against the others to avoid cross-test races.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn tls_safe_accepts_https_and_localhost_http() {
        assert!(is_tls_safe("https://ingest.aeryth.com/v1"));
        assert!(is_tls_safe("http://localhost:3000"));
        assert!(is_tls_safe("http://127.0.0.1:3000"));
        assert!(is_tls_safe("http://[::1]:3000"));
        assert!(!is_tls_safe("http://example.com"));
        assert!(!is_tls_safe("ftp://example.com"));
    }

    #[test]
    fn tls_safe_rejects_empty_host() {
        // Verified against reqwest::Url: "https"/"http" are WHATWG "special"
        // schemes, so an empty authority is a parse *error* ("empty host"),
        // not a URL with an empty host_str. `https:///path` is NOT such a
        // case — the url crate normalizes it to `https://path/` (host
        // "path", non-empty), so it's legitimately accepted, not a bypass.
        assert!(!is_tls_safe("https://"));
        assert!(!is_tls_safe("https:///"));
        assert!(!is_tls_safe("http://"));
    }

    #[test]
    fn tls_safe_rejects_userinfo_bypass() {
        // "localhost:3000" reads as username:password, host is "evil.com".
        assert!(!is_tls_safe("http://localhost:3000@evil.com"));
        assert!(!is_tls_safe("https://user:pass@ok.com"));
    }

    #[test]
    fn tls_safe_rejects_parse_failure() {
        assert!(!is_tls_safe("not a url"));
    }

    #[test]
    fn bind_defaults_to_loopback_and_can_be_overridden() {
        let cfg = Config::default();
        assert_eq!(cfg.bind, "127.0.0.1");

        // file override
        let toml = "port = 8080\nbind = \"0.0.0.0\"\n";
        let file: FileConfig = toml::from_str(toml).unwrap();
        let cfg = Config::from_sources(Some(file), &std::collections::HashMap::new()).unwrap();
        assert_eq!(cfg.bind, "0.0.0.0");

        // env override
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::set_var("AERYTH_BIND", "10.0.0.5");
        let cfg = Config::from_sources(None, &env_map()).unwrap();
        std::env::remove_var("AERYTH_BIND");
        assert_eq!(cfg.bind, "10.0.0.5");
    }

    #[test]
    fn env_overrides_defaults() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::set_var("PROXY_PORT", "9099");
        let cfg = Config::from_sources(None, &env_map()).unwrap();
        std::env::remove_var("PROXY_PORT");
        assert_eq!(cfg.port, 9099);
    }

    #[test]
    fn from_sources_rejects_insecure_upstream() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::set_var("AERYTH_UPSTREAM", "http://evil.com");
        let result = Config::from_sources(None, &env_map());
        std::env::remove_var("AERYTH_UPSTREAM");
        assert!(result.is_err());
    }

    #[test]
    fn identity_defaults_and_file_override() {
        let cfg = Config::default();
        assert_eq!(
            cfg.identity.order,
            vec!["header".to_string(), "ip".to_string()]
        );
        assert_eq!(cfg.identity.trusted_header, "x-user-id");
        assert!(cfg.identity.ldap.is_none());

        let toml = r#"
port = 8080
[identity]
order = ["header", "ip", "ldap"]
trusted_header = "x-remote-user"
[[identity.ip_rules]]
cidr = "10.0.0.0/8"
subject = "corp-lan"
[identity.ldap]
url = "ldaps://dir.example.com"
base_dn = "dc=example,dc=com"
filter = "(uid={key})"
attribute = "mail"
key_source = "header:x-remote-user"
cache_ttl_secs = 300
"#;
        let file: FileConfig = toml::from_str(toml).unwrap();
        let cfg = Config::from_sources(Some(file), &std::collections::HashMap::new()).unwrap();
        assert_eq!(cfg.identity.trusted_header, "x-remote-user");
        assert_eq!(cfg.identity.ip_rules.len(), 1);
        assert_eq!(cfg.identity.ip_rules[0].cidr, "10.0.0.0/8");
        let ldap = cfg.identity.ldap.unwrap();
        assert_eq!(ldap.attribute, "mail");
        assert_eq!(ldap.key_source, "header:x-remote-user");
    }

    #[test]
    fn identity_kerberos_config_parses() {
        let toml = r#"
port = 8080
[identity]
order = ["kerberos", "header"]
[identity.kerberos]
spn = "HTTP/proxy.corp.example@CORP.EXAMPLE"
keytab = "/etc/aeryth/proxy.keytab"
"#;
        let file: FileConfig = toml::from_str(toml).unwrap();
        let cfg = Config::from_sources(Some(file), &std::collections::HashMap::new()).unwrap();
        let k = cfg.identity.kerberos.unwrap();
        assert_eq!(
            k.spn.as_deref(),
            Some("HTTP/proxy.corp.example@CORP.EXAMPLE")
        );
        assert_eq!(k.keytab.as_deref(), Some("/etc/aeryth/proxy.keytab"));
        assert_eq!(
            cfg.identity.order,
            vec!["kerberos".to_string(), "header".to_string()]
        );
    }

    #[test]
    fn shadow_defaults_and_file_override() {
        let cfg = Config::default();
        assert!(cfg.shadow.enabled);
        assert_eq!(cfg.connect_allowed_ports, vec![443]);
        assert!(cfg
            .shadow
            .shadow_hosts
            .iter()
            .any(|h| h.contains("claude.ai")));

        let toml = r#"
port = 8080
connect_allowed_ports = [443, 8443]
[shadow]
enabled = false
approved_hosts = ["api.anthropic.com"]
shadow_hosts = ["chat.openai.com"]
"#;
        let file: FileConfig = toml::from_str(toml).unwrap();
        let cfg = Config::from_sources(Some(file), &std::collections::HashMap::new()).unwrap();
        assert!(!cfg.shadow.enabled);
        assert_eq!(cfg.connect_allowed_ports, vec![443, 8443]);
        assert_eq!(cfg.shadow.approved_hosts, vec!["api.anthropic.com"]);
    }

    #[test]
    fn from_sources_disables_insecure_remote_ingest_without_erroring() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::set_var("AERYTH_UPSTREAM", "https://api.anthropic.com");
        std::env::set_var("AERYTH_INGEST_URL", "http://evil-ingest.com");
        std::env::set_var("AERYTH_INGEST_ACCOUNT", "acct");
        std::env::set_var("AERYTH_INGEST_KEY_ID", "key");
        std::env::set_var("AERYTH_INGEST_SECRET", "secret");
        let result = Config::from_sources(None, &env_map());
        std::env::remove_var("AERYTH_UPSTREAM");
        std::env::remove_var("AERYTH_INGEST_URL");
        std::env::remove_var("AERYTH_INGEST_ACCOUNT");
        std::env::remove_var("AERYTH_INGEST_KEY_ID");
        std::env::remove_var("AERYTH_INGEST_SECRET");
        let cfg = result.unwrap();
        assert!(cfg.ingest.is_none());
    }

    #[test]
    fn policy_defaults_and_file_override() {
        let cfg = Config::default();
        assert!(cfg.policy.enabled);
        assert_eq!(cfg.policy.default_action, "allow");
        assert!(cfg.policy.rules.is_empty());

        let toml = r#"
port = 8080
[policy]
enabled = true
default_action = "allow"
[[policy.rules]]
match = "classification:shadow"
action = "block"
[[policy.rules]]
match = "host:claude.ai"
action = "warn"
"#;
        let file: FileConfig = toml::from_str(toml).unwrap();
        let cfg = Config::from_sources(Some(file), &std::collections::HashMap::new()).unwrap();
        assert_eq!(cfg.policy.rules.len(), 2);
        assert_eq!(cfg.policy.rules[0].r#match, "classification:shadow");
        assert_eq!(cfg.policy.rules[0].action, "block");
    }

    #[test]
    fn mitm_defaults_and_file_override() {
        let cfg = Config::default();
        assert!(!cfg.mitm.enabled); // OFF by default
        assert!(cfg.mitm.ca_dir.ends_with("ca") || !cfg.mitm.ca_dir.is_empty());

        let toml = "port = 8080\n[mitm]\nenabled = true\nca_dir = \"/etc/aeryth/ca\"\n";
        let file: FileConfig = toml::from_str(toml).unwrap();
        let cfg = Config::from_sources(Some(file), &std::collections::HashMap::new()).unwrap();
        assert!(cfg.mitm.enabled);
        assert_eq!(cfg.mitm.ca_dir, "/etc/aeryth/ca");
    }

    #[test]
    fn content_defaults_and_file_override() {
        let cfg = Config::default();
        assert!(!cfg.content.enabled); // OFF by default
        assert_eq!(cfg.content.max_capture_bytes, 262_144);

        let toml = "port = 8080\n[content]\nenabled = true\nmax_capture_bytes = 1024\n";
        let file: FileConfig = toml::from_str(toml).unwrap();
        let cfg = Config::from_sources(Some(file), &std::collections::HashMap::new()).unwrap();
        assert!(cfg.content.enabled);
        assert_eq!(cfg.content.max_capture_bytes, 1024);
    }
}
