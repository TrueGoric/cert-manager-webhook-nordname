use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use thiserror::Error;
use url::Url;

use crate::provider::nordname::NordNameConfig;

pub const DEFAULT_GROUP_NAME: &str = "acme.example.com";
pub const DEFAULT_SOLVER_NAME: &str = "nordname";
pub const DEFAULT_BIND_ADDR: &str = "0.0.0.0:8443";
pub const DEFAULT_NORDNAME_URL: &str = "https://api.nordname.fi/api/v3";

/// Smallest TTL accepted by the solver. ACME challenge records do not need to
/// live for long; this is also the value lego clamps to before calling the
/// NordName API.
pub const MIN_TTL: u32 = 60;
/// Largest TTL accepted for a challenge record. The NordName API can accept
/// longer values, but a challenge record has no reason to outlive an ACME
/// validation and a long TTL enlarges the impact of an accidental or malicious
/// record.
pub const MAX_TTL: u32 = 3_600;
pub const DEFAULT_TTL: u32 = 3_600;
const MAX_SECRET_FILE_BYTES: usize = 16 * 1024;
const MAX_INFLIGHT_RESPONSE_BYTES: usize = 128 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    Kubernetes,
    Disabled,
}

#[derive(Debug, Clone)]
pub struct AuthSettings {
    pub mode: AuthMode,
    pub api_url: Option<Url>,
    pub ca_file: PathBuf,
    pub token_file: PathBuf,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub group_name: String,
    pub solver_name: String,
    pub bind_addr: SocketAddr,
    pub tls_cert_file: Option<PathBuf>,
    pub tls_key_file: Option<PathBuf>,
    pub allow_insecure_http: bool,
    pub auth: AuthSettings,
    pub allowed_zones: Vec<String>,
    pub require_acme_prefix: bool,
    pub validate_acme_value: bool,
    pub max_concurrent: usize,
    pub request_timeout: Duration,
    pub rate_limit_per_minute: u32,
    pub nordname: NordNameConfig,
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("{0} is required")]
    Missing(&'static str),
    #[error("{0} has an invalid value: {1}")]
    Invalid(&'static str, String),
    #[error("TLS_CERT_FILE and TLS_KEY_FILE must be set together")]
    IncompleteTls,
    #[error("could not read {0}: {1}")]
    ReadFile(PathBuf, String),
}

impl Config {
    /// Read configuration from the process environment.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Build configuration from an arbitrary lookup function. Keeping this
    /// separate from [`Config::from_env`] makes configuration testable without
    /// mutating the process environment.
    pub fn from_lookup<F>(lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let group_name =
            get(&lookup, "GROUP_NAME").unwrap_or_else(|| DEFAULT_GROUP_NAME.to_owned());
        validate_group_name(&group_name)?;

        let solver_name =
            get(&lookup, "SOLVER_NAME").unwrap_or_else(|| DEFAULT_SOLVER_NAME.to_owned());
        validate_solver_name(&solver_name)?;

        let bind_addr_raw =
            get(&lookup, "BIND_ADDR").unwrap_or_else(|| DEFAULT_BIND_ADDR.to_owned());
        let bind_addr = bind_addr_raw
            .parse()
            .map_err(|e| ConfigError::Invalid("BIND_ADDR", format!("{bind_addr_raw}: {e}")))?;

        let (tls_cert_file, tls_key_file) =
            match (get(&lookup, "TLS_CERT_FILE"), get(&lookup, "TLS_KEY_FILE")) {
                (Some(cert), Some(key)) => (Some(PathBuf::from(cert)), Some(PathBuf::from(key))),
                (None, None) => (None, None),
                _ => return Err(ConfigError::IncompleteTls),
            };
        let allow_insecure_http = parse_bool(&lookup, "ALLOW_INSECURE_HTTP", false)?;

        let nordname_allow_insecure_http =
            parse_bool(&lookup, "NORDNAME_ALLOW_INSECURE_HTTP", false)?;
        let allowed_hosts = parse_hosts(
            &get(&lookup, "NORDNAME_ALLOWED_HOSTS")
                .unwrap_or_else(|| "api.nordname.fi,api.ote.nordname.fi".to_owned()),
        )?;

        let base_url_raw =
            get(&lookup, "NORDNAME_API_URL").unwrap_or_else(|| DEFAULT_NORDNAME_URL.to_owned());
        let base_url = Url::parse(&base_url_raw)
            .map_err(|e| ConfigError::Invalid("NORDNAME_API_URL", format!("invalid URL: {e}")))?;
        if !matches!(base_url.scheme(), "http" | "https") {
            return Err(ConfigError::Invalid(
                "NORDNAME_API_URL",
                format!("unsupported URL scheme {:?}", base_url.scheme()),
            ));
        }
        if base_url.cannot_be_a_base() {
            return Err(ConfigError::Invalid(
                "NORDNAME_API_URL",
                "the URL must be a hierarchical http(s) URL".to_owned(),
            ));
        }
        if base_url.scheme() != "https" && !nordname_allow_insecure_http {
            return Err(ConfigError::Invalid(
                "NORDNAME_API_URL",
                "HTTPS is required; set NORDNAME_ALLOW_INSECURE_HTTP=true only for local development"
                    .to_owned(),
            ));
        }
        if !base_url.username().is_empty() || base_url.password().is_some() {
            return Err(ConfigError::Invalid(
                "NORDNAME_API_URL",
                "the URL must not contain credentials".to_owned(),
            ));
        }
        if base_url.query().is_some() || base_url.fragment().is_some() {
            return Err(ConfigError::Invalid(
                "NORDNAME_API_URL",
                "the URL must not contain a query or fragment".to_owned(),
            ));
        }
        let host = base_url.host_str().ok_or_else(|| {
            ConfigError::Invalid("NORDNAME_API_URL", "the URL has no host".to_owned())
        })?;
        if !allowed_hosts.iter().any(|allowed| allowed == host) {
            return Err(ConfigError::Invalid(
                "NORDNAME_API_URL",
                format!(
                    "host {host:?} is not in NORDNAME_ALLOWED_HOSTS ({})",
                    allowed_hosts.join(",")
                ),
            ));
        }

        let api_key = match (
            get(&lookup, "NORDNAME_API_KEY"),
            get(&lookup, "NORDNAME_API_KEY_FILE"),
        ) {
            (Some(key), _) => key,
            (None, Some(path)) => {
                let path = PathBuf::from(path);
                let metadata = fs::metadata(&path)
                    .map_err(|e| ConfigError::ReadFile(path.clone(), e.to_string()))?;
                if metadata.len() > MAX_SECRET_FILE_BYTES as u64 {
                    return Err(ConfigError::Invalid(
                        "NORDNAME_API_KEY_FILE",
                        format!("the file is larger than {MAX_SECRET_FILE_BYTES} bytes"),
                    ));
                }
                let raw = fs::read_to_string(&path)
                    .map_err(|e| ConfigError::ReadFile(path.clone(), e.to_string()))?;
                if raw.len() > MAX_SECRET_FILE_BYTES {
                    return Err(ConfigError::Invalid(
                        "NORDNAME_API_KEY_FILE",
                        format!("the file is larger than {MAX_SECRET_FILE_BYTES} bytes"),
                    ));
                }
                let key = raw.trim().to_owned();
                if key.is_empty() {
                    return Err(ConfigError::Invalid(
                        "NORDNAME_API_KEY_FILE",
                        "the file is empty".to_owned(),
                    ));
                }
                key
            }
            (None, None) => {
                return Err(ConfigError::Missing(
                    "NORDNAME_API_KEY or NORDNAME_API_KEY_FILE",
                ));
            }
        };

        let ttl = parse_u32(&lookup, "NORDNAME_TTL", DEFAULT_TTL)?;
        if !(MIN_TTL..=MAX_TTL).contains(&ttl) {
            return Err(ConfigError::Invalid(
                "NORDNAME_TTL",
                format!("must be between {MIN_TTL} and {MAX_TTL}"),
            ));
        }

        let timeout_secs = parse_u32(&lookup, "NORDNAME_HTTP_TIMEOUT_SECS", 10)?;
        if !(1..=60).contains(&timeout_secs) {
            return Err(ConfigError::Invalid(
                "NORDNAME_HTTP_TIMEOUT_SECS",
                "must be between 1 and 60".to_owned(),
            ));
        }

        let retries = parse_u32(&lookup, "NORDNAME_MAX_RETRIES", 2)?;
        if retries > 5 {
            return Err(ConfigError::Invalid(
                "NORDNAME_MAX_RETRIES",
                "must be at most 5".to_owned(),
            ));
        }

        let retry_base_ms = parse_u32(&lookup, "NORDNAME_RETRY_BASE_MS", 200)?;
        if retry_base_ms > 10_000 {
            return Err(ConfigError::Invalid(
                "NORDNAME_RETRY_BASE_MS",
                "must be at most 10000".to_owned(),
            ));
        }

        let max_concurrent = parse_u32(&lookup, "NORDNAME_MAX_CONCURRENT", 8)?;
        if !(1..=64).contains(&max_concurrent) {
            return Err(ConfigError::Invalid(
                "NORDNAME_MAX_CONCURRENT",
                "must be between 1 and 64".to_owned(),
            ));
        }

        let request_timeout_secs = parse_u32(&lookup, "NORDNAME_REQUEST_TIMEOUT_SECS", 30)?;
        if !(1..=120).contains(&request_timeout_secs) {
            return Err(ConfigError::Invalid(
                "NORDNAME_REQUEST_TIMEOUT_SECS",
                "must be between 1 and 120".to_owned(),
            ));
        }

        let rate_limit_per_minute = parse_u32(&lookup, "NORDNAME_RATE_LIMIT_PER_MINUTE", 60)?;
        if !(1..=6_000).contains(&rate_limit_per_minute) {
            return Err(ConfigError::Invalid(
                "NORDNAME_RATE_LIMIT_PER_MINUTE",
                "must be between 1 and 6000".to_owned(),
            ));
        }

        let max_response_bytes =
            parse_u32(&lookup, "NORDNAME_MAX_RESPONSE_BYTES", 4 * 1024 * 1024)?;
        if !(64 * 1024..=64 * 1024 * 1024).contains(&max_response_bytes) {
            return Err(ConfigError::Invalid(
                "NORDNAME_MAX_RESPONSE_BYTES",
                "must be between 65536 and 67108864".to_owned(),
            ));
        }

        let max_zone_records = parse_u32(&lookup, "NORDNAME_MAX_ZONE_RECORDS", 10_000)?;
        if !(1..=100_000).contains(&max_zone_records) {
            return Err(ConfigError::Invalid(
                "NORDNAME_MAX_ZONE_RECORDS",
                "must be between 1 and 100000".to_owned(),
            ));
        }
        let inflight_response_bytes =
            (max_response_bytes as usize).saturating_mul(max_concurrent as usize);
        if inflight_response_bytes > MAX_INFLIGHT_RESPONSE_BYTES {
            return Err(ConfigError::Invalid(
                "NORDNAME_MAX_RESPONSE_BYTES",
                format!(
                    "NORDNAME_MAX_RESPONSE_BYTES × NORDNAME_MAX_CONCURRENT must not exceed \
                     {MAX_INFLIGHT_RESPONSE_BYTES} bytes"
                ),
            ));
        }

        let allowed_zones =
            parse_zones(&get(&lookup, "NORDNAME_ALLOWED_ZONES").unwrap_or_default())?;
        let require_acme_prefix = parse_bool(&lookup, "NORDNAME_REQUIRE_ACME_PREFIX", true)?;
        let validate_acme_value = parse_bool(&lookup, "NORDNAME_VALIDATE_ACME_VALUE", true)?;

        let auth_mode = match get(&lookup, "AUTH_MODE")
            .unwrap_or_else(|| "kubernetes".to_owned())
            .to_ascii_lowercase()
            .as_str()
        {
            "kubernetes" => AuthMode::Kubernetes,
            "disabled" => AuthMode::Disabled,
            other => {
                return Err(ConfigError::Invalid(
                    "AUTH_MODE",
                    format!("{other:?} is not `kubernetes` or `disabled`"),
                ));
            }
        };
        let ca_file =
            PathBuf::from(get(&lookup, "KUBERNETES_CA_FILE").unwrap_or_else(|| {
                "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt".to_owned()
            }));
        let token_file =
            PathBuf::from(get(&lookup, "KUBERNETES_TOKEN_FILE").unwrap_or_else(|| {
                "/var/run/secrets/kubernetes.io/serviceaccount/token".to_owned()
            }));
        let auth_api_url =
            if let Some(raw) = get(&lookup, "KUBERNETES_API_URL") {
                let url = Url::parse(&raw).map_err(|e| {
                    ConfigError::Invalid("KUBERNETES_API_URL", format!("invalid URL: {e}"))
                })?;
                if url.scheme() != "https" {
                    return Err(ConfigError::Invalid(
                        "KUBERNETES_API_URL",
                        "must use HTTPS".to_owned(),
                    ));
                }
                if !url.username().is_empty() || url.password().is_some() {
                    return Err(ConfigError::Invalid(
                        "KUBERNETES_API_URL",
                        "must not contain credentials".to_owned(),
                    ));
                }
                if url.query().is_some() || url.fragment().is_some() {
                    return Err(ConfigError::Invalid(
                        "KUBERNETES_API_URL",
                        "must not contain a query or fragment".to_owned(),
                    ));
                }
                Some(url)
            } else if auth_mode == AuthMode::Kubernetes {
                let host = get(&lookup, "KUBERNETES_SERVICE_HOST").ok_or(ConfigError::Missing(
                    "KUBERNETES_SERVICE_HOST (or KUBERNETES_API_URL)",
                ))?;
                let port = get(&lookup, "KUBERNETES_SERVICE_PORT").ok_or(ConfigError::Missing(
                    "KUBERNETES_SERVICE_PORT (or KUBERNETES_API_URL)",
                ))?;
                let host = if host.contains(':') && !host.starts_with('[') {
                    format!("[{host}]")
                } else {
                    host
                };
                let raw = format!("https://{host}:{port}");
                Some(Url::parse(&raw).map_err(|e| {
                    ConfigError::Invalid("KUBERNETES_API_URL", format!("{raw}: {e}"))
                })?)
            } else {
                None
            };

        let customer_uuid = get(&lookup, "NORDNAME_CUSTOMER_UUID");

        Ok(Self {
            group_name,
            solver_name,
            bind_addr,
            tls_cert_file,
            tls_key_file,
            allow_insecure_http,
            auth: AuthSettings {
                mode: auth_mode,
                api_url: auth_api_url,
                ca_file,
                token_file,
            },
            allowed_zones,
            require_acme_prefix,
            validate_acme_value,
            max_concurrent: max_concurrent as usize,
            request_timeout: Duration::from_secs(u64::from(request_timeout_secs)),
            rate_limit_per_minute,
            nordname: NordNameConfig {
                base_url,
                api_key,
                customer_uuid,
                default_ttl: ttl,
                timeout: Duration::from_secs(u64::from(timeout_secs)),
                max_attempts: retries + 1,
                retry_base: Duration::from_millis(u64::from(retry_base_ms)),
                max_response_bytes: max_response_bytes as usize,
                max_zone_records: max_zone_records as usize,
            },
        })
    }
}

fn get<F>(lookup: &F, key: &str) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    lookup(key)
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn parse_u32<F>(lookup: &F, key: &'static str, default: u32) -> Result<u32, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match get(lookup, key) {
        Some(raw) => raw
            .parse()
            .map_err(|e| ConfigError::Invalid(key, format!("{raw}: {e}"))),
        None => Ok(default),
    }
}

fn parse_bool<F>(lookup: &F, key: &'static str, default: bool) -> Result<bool, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match get(lookup, key) {
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(true),
            "0" | "false" | "no" | "off" => Ok(false),
            _ => Err(ConfigError::Invalid(
                key,
                format!("{raw:?} is not a boolean"),
            )),
        },
        None => Ok(default),
    }
}

fn parse_hosts(raw: &str) -> Result<Vec<String>, ConfigError> {
    let mut hosts = Vec::new();
    for item in raw.split(',') {
        let host = item.trim().to_ascii_lowercase();
        if host.is_empty() {
            continue;
        }
        if host.len() > 253
            || host.starts_with('.')
            || host.ends_with('.')
            || host.contains("..")
            || host.contains(':')
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return Err(ConfigError::Invalid(
                "NORDNAME_ALLOWED_HOSTS",
                format!("{host:?} is not a valid host name"),
            ));
        }
        if !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    if hosts.is_empty() {
        return Err(ConfigError::Invalid(
            "NORDNAME_ALLOWED_HOSTS",
            "at least one host is required".to_owned(),
        ));
    }
    Ok(hosts)
}

fn parse_zones(raw: &str) -> Result<Vec<String>, ConfigError> {
    let mut zones = Vec::new();
    for item in raw.split(',') {
        if item.trim().is_empty() {
            continue;
        }
        let zone = crate::provider::normalise_zone(item).map_err(|error| {
            ConfigError::Invalid("NORDNAME_ALLOWED_ZONES", format!("{item:?}: {error}"))
        })?;
        if !zones.contains(&zone) {
            zones.push(zone);
        }
    }
    Ok(zones)
}

fn validate_group_name(value: &str) -> Result<(), ConfigError> {
    if value.len() > 253
        || value.is_empty()
        || value.starts_with('.')
        || value.ends_with('.')
        || value.contains("..")
        || value.bytes().any(|b| b.is_ascii_uppercase())
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(ConfigError::Invalid(
            "GROUP_NAME",
            format!("{value:?} is not a valid API group name"),
        ));
    }
    Ok(())
}

fn validate_solver_name(value: &str) -> Result<(), ConfigError> {
    let valid = !value.is_empty()
        && value.len() <= 63
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !value.starts_with('-')
        && !value.ends_with('-');
    if !valid {
        return Err(ConfigError::Invalid(
            "SOLVER_NAME",
            format!("{value:?} must be a lowercase DNS label"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn config_from(pairs: &[(&str, &str)]) -> Result<Config, ConfigError> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        Config::from_lookup(|key| map.get(key).cloned())
    }

    fn base_pairs() -> Vec<(&'static str, &'static str)> {
        vec![
            ("NORDNAME_API_KEY", "secret"),
            ("GROUP_NAME", "acme.example.test"),
            ("BIND_ADDR", "127.0.0.1:8443"),
            ("AUTH_MODE", "disabled"),
        ]
    }

    #[test]
    fn parses_minimal_configuration() {
        let config = config_from(&base_pairs()).expect("valid config");
        assert_eq!(config.group_name, "acme.example.test");
        assert_eq!(config.solver_name, "nordname");
        assert_eq!(config.bind_addr, "127.0.0.1:8443".parse().unwrap());
        assert_eq!(config.nordname.default_ttl, DEFAULT_TTL);
        assert_eq!(config.nordname.max_attempts, 3);
        assert_eq!(config.auth.mode, AuthMode::Disabled);
        assert!(config.allowed_zones.is_empty());
        assert!(config.require_acme_prefix);
        assert!(config.validate_acme_value);
        assert_eq!(config.max_concurrent, 8);
        assert_eq!(config.rate_limit_per_minute, 60);
        assert!(config.tls_cert_file.is_none());
    }

    #[test]
    fn reads_api_key_from_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("key");
        std::fs::write(&path, "  from-file\n").expect("write key");
        let mut pairs = base_pairs();
        pairs.retain(|(key, _)| *key != "NORDNAME_API_KEY");
        pairs.push(("NORDNAME_API_KEY_FILE", path.to_str().unwrap()));
        let config = config_from(&pairs).expect("valid config");
        assert_eq!(config.nordname.api_key, "from-file");
    }

    #[test]
    fn rejects_an_oversized_api_key_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("key");
        std::fs::write(&path, "x".repeat(MAX_SECRET_FILE_BYTES + 1)).expect("write key");
        let mut pairs = base_pairs();
        pairs.retain(|(key, _)| *key != "NORDNAME_API_KEY");
        pairs.push(("NORDNAME_API_KEY_FILE", path.to_str().unwrap()));
        assert!(matches!(
            config_from(&pairs),
            Err(ConfigError::Invalid("NORDNAME_API_KEY_FILE", _))
        ));
    }

    #[test]
    fn requires_an_api_key() {
        let mut pairs = base_pairs();
        pairs.retain(|(key, _)| *key != "NORDNAME_API_KEY");
        let err = config_from(&pairs).expect_err("missing key");
        assert!(matches!(err, ConfigError::Missing(_)));
    }

    #[test]
    fn rejects_incomplete_tls_configuration() {
        let mut pairs = base_pairs();
        pairs.push(("TLS_CERT_FILE", "/tmp/tls.crt"));
        let err = config_from(&pairs).expect_err("incomplete TLS");
        assert!(matches!(err, ConfigError::IncompleteTls));
    }

    #[test]
    fn rejects_ttl_outside_supported_range() {
        let mut pairs = base_pairs();
        pairs.push(("NORDNAME_TTL", "10"));
        let err = config_from(&pairs).expect_err("ttl too small");
        assert!(matches!(err, ConfigError::Invalid("NORDNAME_TTL", _)));
    }

    #[test]
    fn rejects_invalid_group_and_solver_names() {
        let mut pairs = base_pairs();
        pairs.push(("GROUP_NAME", "bad group/name"));
        assert!(config_from(&pairs).is_err());

        let mut pairs = base_pairs();
        pairs.push(("SOLVER_NAME", "Bad_Name"));
        assert!(config_from(&pairs).is_err());
    }

    #[test]
    fn parses_retry_and_timeout_settings() {
        let mut pairs = base_pairs();
        pairs.push(("NORDNAME_HTTP_TIMEOUT_SECS", "5"));
        pairs.push(("NORDNAME_MAX_RETRIES", "0"));
        pairs.push(("NORDNAME_RETRY_BASE_MS", "1"));
        let config = config_from(&pairs).expect("valid config");
        assert_eq!(config.nordname.timeout, Duration::from_secs(5));
        assert_eq!(config.nordname.max_attempts, 1);
        assert_eq!(config.nordname.retry_base, Duration::from_millis(1));
    }

    #[test]
    fn requires_https_for_the_nordname_api_by_default() {
        let mut pairs = base_pairs();
        pairs.push(("NORDNAME_API_URL", "http://api.nordname.fi/api/v3"));
        assert!(matches!(
            config_from(&pairs),
            Err(ConfigError::Invalid("NORDNAME_API_URL", _))
        ));

        let mut pairs = base_pairs();
        pairs.push(("NORDNAME_API_URL", "http://api.nordname.fi/api/v3"));
        pairs.push(("NORDNAME_ALLOW_INSECURE_HTTP", "true"));
        assert!(config_from(&pairs).is_ok());
    }

    #[test]
    fn rejects_api_hosts_outside_the_allowlist() {
        let mut pairs = base_pairs();
        pairs.push(("NORDNAME_API_URL", "https://evil.example/api/v3"));
        assert!(matches!(
            config_from(&pairs),
            Err(ConfigError::Invalid("NORDNAME_API_URL", _))
        ));

        let mut pairs = base_pairs();
        pairs.push(("NORDNAME_API_URL", "https://evil.example/api/v3"));
        pairs.push(("NORDNAME_ALLOWED_HOSTS", "evil.example"));
        assert!(config_from(&pairs).is_ok());
    }

    #[test]
    fn rejects_api_url_credentials_and_queries() {
        for url in [
            "https://user:pass@api.nordname.fi/api/v3",
            "https://api.nordname.fi/api/v3?x=1",
            "https://api.nordname.fi/api/v3#fragment",
        ] {
            let mut pairs = base_pairs();
            pairs.push(("NORDNAME_API_URL", url));
            assert!(
                matches!(
                    config_from(&pairs),
                    Err(ConfigError::Invalid("NORDNAME_API_URL", _))
                ),
                "{url} should be rejected"
            );
        }
    }

    #[test]
    fn url_parse_errors_do_not_echo_credentials() {
        for key in ["NORDNAME_API_URL", "KUBERNETES_API_URL"] {
            let mut pairs = base_pairs();
            pairs.push((key, "https://user:secret@["));
            let error = config_from(&pairs).expect_err("invalid URL");
            let message = error.to_string();
            assert!(
                !message.contains("secret"),
                "{key} error leaked credentials: {message}"
            );
        }
    }

    #[test]
    fn parses_dns_scope_policy() {
        let mut pairs = base_pairs();
        pairs.push(("NORDNAME_ALLOWED_ZONES", "Example.COM, example.net"));
        pairs.push(("NORDNAME_REQUIRE_ACME_PREFIX", "false"));
        pairs.push(("NORDNAME_VALIDATE_ACME_VALUE", "false"));
        let config = config_from(&pairs).expect("valid config");
        assert_eq!(
            config.allowed_zones,
            vec!["example.com".to_owned(), "example.net".to_owned()]
        );
        assert!(!config.require_acme_prefix);
        assert!(!config.validate_acme_value);
    }

    #[test]
    fn rejects_invalid_allowed_zones() {
        let mut pairs = base_pairs();
        pairs.push(("NORDNAME_ALLOWED_ZONES", "bad zone"));
        assert!(matches!(
            config_from(&pairs),
            Err(ConfigError::Invalid("NORDNAME_ALLOWED_ZONES", _))
        ));
    }

    #[test]
    fn parses_auth_defaults_and_requires_api_endpoint() {
        let mut pairs = base_pairs();
        pairs.retain(|(key, _)| *key != "AUTH_MODE");
        pairs.push(("KUBERNETES_SERVICE_HOST", "10.0.0.1"));
        pairs.push(("KUBERNETES_SERVICE_PORT", "443"));
        let config = config_from(&pairs).expect("valid config");
        assert_eq!(config.auth.mode, AuthMode::Kubernetes);
        assert_eq!(
            config.auth.api_url.as_ref().unwrap().as_str(),
            "https://10.0.0.1/"
        );

        let mut pairs = base_pairs();
        pairs.retain(|(key, _)| *key != "AUTH_MODE");
        assert!(matches!(
            config_from(&pairs),
            Err(ConfigError::Missing(
                "KUBERNETES_SERVICE_HOST (or KUBERNETES_API_URL)"
            ))
        ));
    }

    #[test]
    fn rejects_invalid_auth_mode_and_http_api_url() {
        let mut pairs = base_pairs();
        pairs.push(("AUTH_MODE", "none"));
        assert!(matches!(
            config_from(&pairs),
            Err(ConfigError::Invalid("AUTH_MODE", _))
        ));

        let mut pairs = base_pairs();
        pairs.push(("AUTH_MODE", "kubernetes"));
        pairs.push(("KUBERNETES_API_URL", "http://10.0.0.1:443"));
        assert!(matches!(
            config_from(&pairs),
            Err(ConfigError::Invalid("KUBERNETES_API_URL", _))
        ));
    }

    #[test]
    fn rejects_kubernetes_api_url_credentials_and_queries() {
        for url in [
            "https://user:pass@10.0.0.1:443",
            "https://10.0.0.1:443?x=1",
            "https://10.0.0.1:443#fragment",
        ] {
            let mut pairs = base_pairs();
            pairs.retain(|(key, _)| *key != "AUTH_MODE");
            pairs.push(("AUTH_MODE", "kubernetes"));
            pairs.push(("KUBERNETES_API_URL", url));
            assert!(
                matches!(
                    config_from(&pairs),
                    Err(ConfigError::Invalid("KUBERNETES_API_URL", _))
                ),
                "{url} should be rejected"
            );
        }
    }

    #[test]
    fn rejects_unsafe_concurrency_and_response_limits() {
        let mut pairs = base_pairs();
        pairs.push(("NORDNAME_MAX_CONCURRENT", "0"));
        assert!(config_from(&pairs).is_err());

        let mut pairs = base_pairs();
        pairs.push(("NORDNAME_MAX_RESPONSE_BYTES", "1"));
        assert!(config_from(&pairs).is_err());

        let mut pairs = base_pairs();
        pairs.push(("NORDNAME_MAX_ZONE_RECORDS", "100001"));
        assert!(config_from(&pairs).is_err());

        let mut pairs = base_pairs();
        pairs.push(("NORDNAME_MAX_RESPONSE_BYTES", "67108864"));
        assert!(matches!(
            config_from(&pairs),
            Err(ConfigError::Invalid("NORDNAME_MAX_RESPONSE_BYTES", _))
        ));
    }
}
