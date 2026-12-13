use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use reqwest::{Method, Response};
use thiserror::Error;
use url::Url;

use super::models::{ApiError, DnsRecord};
use crate::logging::sanitize_log_value;

/// NordName's DNS API uses the `token <key>` authorisation scheme.
const AUTHORIZATION_SCHEME: &str = "token";
const CUSTOMER_UUID_HEADER: &str = "X-Customer-UUID";
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Error)]
pub enum NordNameError {
    #[error("NordName API returned HTTP {status}: {detail}")]
    Http { status: u16, detail: String },
    #[error("NordName API request failed: {0}")]
    Transport(String),
    #[error("NordName API response could not be decoded: {0}")]
    Decode(String),
    #[error("invalid NordName client configuration: {0}")]
    Config(String),
}

impl NordNameError {
    fn is_retryable(&self) -> bool {
        match self {
            Self::Http { status, .. } => {
                matches!(*status, 408 | 425 | 429) || (500..=599).contains(status)
            }
            Self::Transport(_) => true,
            Self::Decode(_) | Self::Config(_) => false,
        }
    }

    fn is_not_found(&self) -> bool {
        matches!(self, Self::Http { status: 404, .. })
    }
}

#[derive(Clone)]
pub struct NordNameClient {
    http: reqwest::Client,
    base_url: Url,
    api_key: String,
    customer_uuid: Option<String>,
    max_attempts: u32,
    retry_base: Duration,
    max_response_bytes: usize,
    max_zone_records: usize,
}

impl std::fmt::Debug for NordNameClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NordNameClient")
            .field("base_url", &self.base_url)
            .field("api_key", &"<redacted>")
            .field("customer_uuid", &self.customer_uuid.is_some())
            .field("max_attempts", &self.max_attempts)
            .field("retry_base", &self.retry_base)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("max_zone_records", &self.max_zone_records)
            .finish()
    }
}

impl NordNameClient {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        base_url: Url,
        api_key: impl Into<String>,
        customer_uuid: Option<String>,
        timeout: Duration,
        max_attempts: u32,
        retry_base: Duration,
        max_response_bytes: usize,
        max_zone_records: usize,
    ) -> Result<Self, NordNameError> {
        let api_key = api_key.into();
        if api_key.trim().is_empty() {
            return Err(NordNameError::Config(
                "the NordName API key is empty".to_owned(),
            ));
        }
        if !is_header_safe(&api_key) {
            return Err(NordNameError::Config(
                "the NordName API key contains characters that are not allowed in an HTTP header"
                    .to_owned(),
            ));
        }
        if !matches!(base_url.scheme(), "http" | "https") {
            return Err(NordNameError::Config(
                "the API base URL must use http or https".to_owned(),
            ));
        }
        if base_url.cannot_be_a_base() || base_url.host_str().is_none() {
            return Err(NordNameError::Config(
                "the API base URL must be a hierarchical http(s) URL".to_owned(),
            ));
        }
        if !base_url.username().is_empty() || base_url.password().is_some() {
            return Err(NordNameError::Config(
                "the API base URL must not contain credentials".to_owned(),
            ));
        }
        if base_url.query().is_some() || base_url.fragment().is_some() {
            return Err(NordNameError::Config(
                "the API base URL must not contain a query or fragment".to_owned(),
            ));
        }
        if timeout.is_zero() {
            return Err(NordNameError::Config(
                "the HTTP timeout must be greater than zero".to_owned(),
            ));
        }
        if max_response_bytes == 0 {
            return Err(NordNameError::Config(
                "the maximum response size must be greater than zero".to_owned(),
            ));
        }
        if max_zone_records == 0 {
            return Err(NordNameError::Config(
                "the maximum zone record count must be greater than zero".to_owned(),
            ));
        }
        let customer_uuid = customer_uuid.filter(|value| !value.trim().is_empty());
        if let Some(customer_uuid) = &customer_uuid
            && !is_header_safe(customer_uuid)
        {
            return Err(NordNameError::Config(
                "the customer UUID contains characters that are not allowed in an HTTP header"
                    .to_owned(),
            ));
        }
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout.min(Duration::from_secs(5)))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("acme-solver/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| NordNameError::Config(format!("could not build HTTP client: {e}")))?;

        Ok(Self {
            http,
            base_url,
            api_key,
            customer_uuid,
            max_attempts: max_attempts.max(1),
            retry_base,
            max_response_bytes,
            max_zone_records,
        })
    }

    /// List every record in a zone.
    pub async fn get_zone(&self, domain: &str) -> Result<Vec<DnsRecord>, NordNameError> {
        let response = self
            .execute(
                Method::GET,
                &["domain", domain, "get_dns_zone"],
                &[],
                true,
                &[],
            )
            .await?;
        let body = read_limited(response, self.max_response_bytes).await?;
        let records: Vec<DnsRecord> =
            serde_json::from_slice(&body).map_err(|e| NordNameError::Decode(e.to_string()))?;
        if records.len() > self.max_zone_records {
            return Err(NordNameError::Decode(format!(
                "zone contains {} records, which exceeds the limit of {}",
                records.len(),
                self.max_zone_records
            )));
        }
        tracing::debug!(
            domain = %sanitize_log_value(domain, 253),
            records = records.len(),
            "listed NordName DNS zone"
        );
        Ok(records)
    }

    /// Add a TXT record. NordName accepts these parameters as query arguments.
    ///
    /// POST is deliberately not retried automatically: a timeout after the
    /// server accepted the request could create duplicate records. cert-manager
    /// retries the whole challenge, and `present` is idempotent.
    pub async fn add_txt_record(
        &self,
        domain: &str,
        name: &str,
        content: &str,
        ttl: u32,
    ) -> Result<DnsRecord, NordNameError> {
        let query = vec![
            ("name".to_owned(), name.to_owned()),
            ("type".to_owned(), "TXT".to_owned()),
            ("ttl".to_owned(), ttl.to_string()),
            ("content".to_owned(), content.to_owned()),
        ];
        let response = self
            .execute(
                Method::POST,
                &["domain", domain, "add_dns_record"],
                &query,
                false,
                &[content],
            )
            .await?;
        let body = read_limited(response, self.max_response_bytes).await?;
        serde_json::from_slice(&body).map_err(|e| NordNameError::Decode(e.to_string()))
    }

    /// Delete one record by its NordName record ID.
    pub async fn delete_record(&self, domain: &str, id: &str) -> Result<(), NordNameError> {
        self.execute(
            Method::DELETE,
            &["domain", domain, "delete_dns_record"],
            &[("id".to_owned(), id.to_owned())],
            true,
            &[],
        )
        .await?;
        Ok(())
    }

    async fn execute(
        &self,
        method: Method,
        path_segments: &[&str],
        query: &[(String, String)],
        retry: bool,
        redactions: &[&str],
    ) -> Result<Response, NordNameError> {
        let url = self.endpoint(path_segments, query)?;
        let operation = path_segments.last().copied().unwrap_or("request");
        let domain = path_segments.get(1).copied().unwrap_or_default();
        let mut attempt = 0;

        loop {
            attempt += 1;
            let started = Instant::now();
            let mut request = self
                .http
                .request(method.clone(), url.clone())
                .header(
                    reqwest::header::AUTHORIZATION,
                    format!("{AUTHORIZATION_SCHEME} {}", self.api_key),
                )
                .header(reqwest::header::ACCEPT, "application/json");

            if let Some(customer_uuid) = &self.customer_uuid {
                request = request.header(CUSTOMER_UUID_HEADER, customer_uuid);
            }

            let response = match request.send().await {
                Ok(response) => response,
                Err(error) => {
                    let kind = transport_error_kind(&error);
                    let retrying = retry && attempt < self.max_attempts;
                    tracing::warn!(
                        method = %method,
                        domain = %sanitize_log_value(domain, 253),
                        operation = %sanitize_log_value(operation, 64),
                        attempt,
                        max_attempts = self.max_attempts,
                        retrying,
                        error_kind = kind,
                        "NordName API request failed"
                    );
                    let error = NordNameError::Transport(format!("request failed ({kind})"));
                    if retrying {
                        self.sleep_before_retry(attempt, None).await;
                        continue;
                    }
                    return Err(error);
                }
            };

            tracing::debug!(
                method = %method,
                domain = %sanitize_log_value(domain, 253),
                operation = %sanitize_log_value(operation, 64),
                attempt,
                status = response.status().as_u16(),
                elapsed_ms = elapsed_ms(started),
                "NordName API request completed"
            );

            if response.status().is_success() {
                return Ok(response);
            }

            let status = response.status().as_u16();
            let retry_after = parse_retry_after(&response);
            let error = self.error_from_response(response, redactions).await;
            if retry && error.is_retryable() && attempt < self.max_attempts {
                tracing::warn!(
                    method = %method,
                    domain = %sanitize_log_value(domain, 253),
                    operation = %sanitize_log_value(operation, 64),
                    attempt,
                    max_attempts = self.max_attempts,
                    status,
                    error = %sanitize_log_value(&error.to_string(), 512),
                    "retrying a transient NordName API error"
                );
                self.sleep_before_retry(attempt, retry_after).await;
                continue;
            }
            return Err(error);
        }
    }

    fn endpoint(
        &self,
        path_segments: &[&str],
        query: &[(String, String)],
    ) -> Result<Url, NordNameError> {
        let mut url = self.base_url.clone();
        {
            let mut segments = url.path_segments_mut().map_err(|_| {
                NordNameError::Config("the API base URL cannot contain path segments".to_owned())
            })?;
            segments.pop_if_empty();
            for segment in path_segments {
                segments.push(segment);
            }
        }
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (key, value) in query {
                pairs.append_pair(key, value);
            }
        }
        Ok(url)
    }

    async fn error_from_response(&self, response: Response, redactions: &[&str]) -> NordNameError {
        let status = response.status().as_u16();
        let limit = MAX_ERROR_BODY_BYTES.min(self.max_response_bytes);
        let body = match read_limited(response, limit).await {
            Ok(body) => body,
            Err(error) => {
                return NordNameError::Http {
                    status,
                    detail: truncate(&error.to_string(), 512),
                };
            }
        };
        let text = String::from_utf8_lossy(&body);

        if let Ok(api_error) = serde_json::from_str::<ApiError>(&text) {
            let mut detail = redact(
                &api_error.detail,
                &self.api_key,
                self.customer_uuid.as_deref(),
                redactions,
            );
            if let Some(code) = api_error.error_code {
                detail.push_str(&format!(" (error_code={code})"));
            }
            return NordNameError::Http {
                status,
                detail: truncate(&detail, 512),
            };
        }

        NordNameError::Http {
            status,
            detail: truncate(
                &redact(
                    &text,
                    &self.api_key,
                    self.customer_uuid.as_deref(),
                    redactions,
                ),
                512,
            ),
        }
    }

    async fn sleep_before_retry(&self, attempt: u32, retry_after: Option<Duration>) {
        // 200ms, 400ms, 800ms ... capped at 5 seconds. Configurable base, plus
        // a small jitter so parallel challenges do not retry in lockstep.
        let multiplier = 1u32 << (attempt.saturating_sub(1).min(5));
        let mut delay = self
            .retry_base
            .saturating_mul(multiplier)
            .min(Duration::from_secs(5));
        if let Some(retry_after) = retry_after {
            delay = delay.max(retry_after.min(Duration::from_secs(5)));
        }
        delay += jitter();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
    }
}

async fn read_limited(mut response: Response, max: usize) -> Result<Vec<u8>, NordNameError> {
    if let Some(length) = response.content_length()
        && length > max as u64
    {
        return Err(NordNameError::Decode(format!(
            "response body is larger than the limit of {max} bytes"
        )));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|error| {
        NordNameError::Transport(format!("request failed ({})", transport_error_kind(&error)))
    })? {
        if body.len().saturating_add(chunk.len()) > max {
            return Err(NordNameError::Decode(format!(
                "response body is larger than the limit of {max} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn transport_error_kind(error: &reqwest::Error) -> &'static str {
    if error.is_timeout() {
        "timeout"
    } else if error.is_connect() {
        "connect"
    } else if error.is_body() {
        "body"
    } else if error.is_decode() {
        "decode"
    } else if error.is_request() {
        "request"
    } else {
        "transport"
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn parse_retry_after(response: &Response) -> Option<Duration> {
    response
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map(Duration::from_secs)
}

fn jitter() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| Duration::from_millis(u64::from(duration.subsec_nanos()) % 100))
        .unwrap_or_default()
}

fn is_header_safe(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 8 * 1024
        && value.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}

fn redact(value: &str, api_key: &str, customer_uuid: Option<&str>, redactions: &[&str]) -> String {
    let mut output = value.to_owned();
    for secret in std::iter::once(api_key)
        .chain(customer_uuid)
        .chain(redactions.iter().copied())
    {
        if secret.is_empty() {
            continue;
        }
        output = output.replace(secret, "[REDACTED]");
        let encoded: String = url::form_urlencoded::byte_serialize(secret.as_bytes()).collect();
        if encoded != secret {
            output = output.replace(&encoded, "[REDACTED]");
        }
    }
    output
}

fn truncate(value: &str, max_len: usize) -> String {
    if value.len() <= max_len {
        value.to_owned()
    } else {
        let mut end = max_len;
        while !value.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}…", &value[..end])
    }
}

impl NordNameError {
    pub fn is_zone_not_found(&self) -> bool {
        self.is_not_found()
    }

    pub fn is_auth_error(&self) -> bool {
        matches!(
            self,
            Self::Http {
                status: 401 | 403,
                ..
            }
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(base_url: &str) -> NordNameClient {
        NordNameClient::new(
            Url::parse(base_url).unwrap(),
            "secret",
            None,
            Duration::from_secs(5),
            1,
            Duration::from_millis(0),
            4 * 1024 * 1024,
            10_000,
        )
        .unwrap()
    }

    #[test]
    fn builds_endpoints_without_double_slashes() {
        let client = client("https://api.nordname.fi/api/v3");
        let url = client
            .endpoint(
                &["domain", "example.com", "get_dns_zone"],
                &[("name".to_owned(), "_acme-challenge".to_owned())],
            )
            .unwrap();
        assert_eq!(
            url.as_str(),
            "https://api.nordname.fi/api/v3/domain/example.com/get_dns_zone?name=_acme-challenge"
        );
    }

    #[test]
    fn preserves_a_trailing_slash_in_the_base_url() {
        let client = client("https://api.nordname.fi/api/v3/");
        let url = client
            .endpoint(&["domain", "example.com", "get_dns_zone"], &[])
            .unwrap();
        assert_eq!(
            url.as_str(),
            "https://api.nordname.fi/api/v3/domain/example.com/get_dns_zone"
        );
    }

    #[test]
    fn percent_encodes_query_values() {
        let client = client("https://api.nordname.fi/api/v3");
        let url = client
            .endpoint(
                &["domain", "example.com", "add_dns_record"],
                &[("content".to_owned(), "a+b/c=".to_owned())],
            )
            .unwrap();
        assert_eq!(
            url.as_str(),
            "https://api.nordname.fi/api/v3/domain/example.com/add_dns_record?content=a%2Bb%2Fc%3D"
        );
    }

    #[test]
    fn rejects_an_empty_api_key() {
        let err = NordNameClient::new(
            Url::parse("https://api.nordname.fi/api/v3").unwrap(),
            "  ",
            None,
            Duration::from_secs(5),
            1,
            Duration::ZERO,
            4 * 1024 * 1024,
            10_000,
        )
        .unwrap_err();
        assert!(matches!(err, NordNameError::Config(_)));
    }

    #[test]
    fn rejects_header_unsafe_credentials() {
        let base = || Url::parse("https://api.nordname.fi/api/v3").unwrap();
        let err = NordNameClient::new(
            base(),
            "key\r\nInjected: yes",
            None,
            Duration::from_secs(5),
            1,
            Duration::ZERO,
            4 * 1024 * 1024,
            10_000,
        )
        .unwrap_err();
        assert!(matches!(err, NordNameError::Config(_)));

        let err = NordNameClient::new(
            base(),
            "key",
            Some("customer\ninjected".to_owned()),
            Duration::from_secs(5),
            1,
            Duration::ZERO,
            4 * 1024 * 1024,
            10_000,
        )
        .unwrap_err();
        assert!(matches!(err, NordNameError::Config(_)));
    }

    #[test]
    fn rejects_ambiguous_or_insecure_base_urls() {
        for url in [
            "ftp://api.nordname.fi/api/v3",
            "https://user:pass@api.nordname.fi/api/v3",
            "https://api.nordname.fi/api/v3?x=1",
            "https://api.nordname.fi/api/v3#fragment",
        ] {
            let err = NordNameClient::new(
                Url::parse(url).unwrap(),
                "key",
                None,
                Duration::from_secs(5),
                1,
                Duration::ZERO,
                4 * 1024 * 1024,
                10_000,
            )
            .unwrap_err();
            assert!(matches!(err, NordNameError::Config(_)), "{url}");
        }
    }

    #[test]
    fn rejects_zero_limits_and_timeouts() {
        for (timeout, max_response_bytes, max_zone_records) in [
            (Duration::ZERO, 4 * 1024 * 1024, 10_000),
            (Duration::from_secs(5), 0, 10_000),
            (Duration::from_secs(5), 4 * 1024 * 1024, 0),
        ] {
            let err = NordNameClient::new(
                Url::parse("https://api.nordname.fi/api/v3").unwrap(),
                "key",
                None,
                timeout,
                1,
                Duration::ZERO,
                max_response_bytes,
                max_zone_records,
            )
            .unwrap_err();
            assert!(matches!(err, NordNameError::Config(_)));
        }
    }

    #[test]
    fn redacts_the_api_key_and_customer_uuid() {
        assert_eq!(
            redact("key and customer-uuid", "key", Some("customer-uuid"), &[]),
            "[REDACTED] and [REDACTED]"
        );
    }

    #[test]
    fn redacts_url_encoded_secrets() {
        assert_eq!(
            redact("a%2Bb%2Fc%3D", "key", None, &["a+b/c="]),
            "[REDACTED]"
        );
    }

    #[test]
    fn debug_does_not_leak_the_api_key() {
        let client = NordNameClient::new(
            Url::parse("https://api.nordname.fi/api/v3").unwrap(),
            "super-secret-key",
            None,
            Duration::from_secs(5),
            1,
            Duration::ZERO,
            4 * 1024 * 1024,
            10_000,
        )
        .unwrap();
        let debug = format!("{client:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("super-secret-key"));
    }

    #[test]
    fn classifies_retryable_statuses() {
        assert!(
            NordNameError::Http {
                status: 429,
                detail: String::new()
            }
            .is_retryable()
        );
        assert!(
            NordNameError::Http {
                status: 503,
                detail: String::new()
            }
            .is_retryable()
        );
        assert!(
            !NordNameError::Http {
                status: 400,
                detail: String::new()
            }
            .is_retryable()
        );
        assert!(
            !NordNameError::Http {
                status: 401,
                detail: String::new()
            }
            .is_retryable()
        );
    }

    #[test]
    fn truncates_long_error_bodies_on_a_char_boundary() {
        assert_eq!(truncate("short", 10), "short");
        assert_eq!(truncate("abcdef", 3), "abc…");
        assert_eq!(truncate("äöü", 4), "äö…");
    }

    #[test]
    fn limits_the_error_body_size() {
        assert_eq!(truncate(&"x".repeat(1000), 512).len(), 512 + "…".len());
    }
}
