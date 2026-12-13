mod client;
mod models;

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use url::Url;

use super::{DnsProvider, ProviderError, TxtRecord};
use crate::logging::sanitize_log_value;
pub use client::{NordNameClient, NordNameError};
pub use models::{ApiError, DnsRecord};

pub const DEFAULT_BASE_URL: &str = "https://api.nordname.fi/api/v3";
pub const DEFAULT_TTL: u32 = 3_600;

#[derive(Clone)]
pub struct NordNameConfig {
    pub base_url: Url,
    pub api_key: String,
    pub customer_uuid: Option<String>,
    pub default_ttl: u32,
    pub timeout: Duration,
    pub max_attempts: u32,
    pub retry_base: Duration,
    pub max_response_bytes: usize,
    pub max_zone_records: usize,
}

impl std::fmt::Debug for NordNameConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NordNameConfig")
            .field("base_url", &self.base_url)
            .field("api_key", &"<redacted>")
            .field("customer_uuid", &self.customer_uuid.is_some())
            .field("default_ttl", &self.default_ttl)
            .field("timeout", &self.timeout)
            .field("max_attempts", &self.max_attempts)
            .field("retry_base", &self.retry_base)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("max_zone_records", &self.max_zone_records)
            .finish()
    }
}

impl NordNameConfig {
    pub fn new(api_key: impl Into<String>, base_url: Url) -> Self {
        Self {
            base_url,
            api_key: api_key.into(),
            customer_uuid: None,
            default_ttl: DEFAULT_TTL,
            timeout: Duration::from_secs(30),
            max_attempts: 4,
            retry_base: Duration::from_millis(200),
            max_response_bytes: 4 * 1024 * 1024,
            max_zone_records: 10_000,
        }
    }
}

/// NordName DNS provider.
///
/// The `present` and `cleanup` operations are intentionally stateless with
/// respect to record IDs: the zone is read first and records are matched by
/// name and TXT value. That makes cleanup safe after a webhook restart and
/// lets several ACME validations for the same name coexist.
#[derive(Debug, Clone)]
pub struct NordNameProvider {
    client: NordNameClient,
    locks: KeyedLocks,
}

impl NordNameProvider {
    pub fn new(config: NordNameConfig) -> Result<Self, ProviderError> {
        let client = NordNameClient::new(
            config.base_url,
            config.api_key,
            config.customer_uuid,
            config.timeout,
            config.max_attempts,
            config.retry_base,
            config.max_response_bytes,
            config.max_zone_records,
        )
        .map_err(|e| match e {
            NordNameError::Config(message) => ProviderError::Config(message),
            other => ProviderError::Request(other.to_string()),
        })?;
        Ok(Self {
            client,
            locks: KeyedLocks::default(),
        })
    }

    async fn present_locked(&self, record: &TxtRecord) -> Result<(), ProviderError> {
        let records = self
            .client
            .get_zone(&record.zone)
            .await
            .map_err(provider_error)?;

        tracing::debug!(
            zone = %record.zone,
            name = %record.absolute_name(),
            zone_records = records.len(),
            "checking for an existing ACME challenge TXT record"
        );

        if records
            .iter()
            .any(|existing| record_matches(existing, record))
        {
            tracing::debug!(
                zone = %record.zone,
                name = %record.absolute_name(),
                "TXT record already exists; present is idempotent"
            );
            return Ok(());
        }

        let created = self
            .client
            .add_txt_record(&record.zone, &record.name, &record.value, record.ttl)
            .await
            .map_err(provider_error)?;

        tracing::info!(
            zone = %record.zone,
            name = %record.absolute_name(),
            record_id = %sanitize_log_value(&created.id, 128),
            ttl = record.ttl,
            "created ACME challenge TXT record"
        );
        Ok(())
    }

    async fn cleanup_locked(&self, record: &TxtRecord) -> Result<(), ProviderError> {
        let records = match self.client.get_zone(&record.zone).await {
            Ok(records) => records,
            Err(error) if error.is_zone_not_found() => {
                tracing::warn!(
                    zone = %record.zone,
                    "zone does not exist during cleanup; treating the record as already gone"
                );
                return Ok(());
            }
            Err(error) => return Err(provider_error(error)),
        };

        let matching: Vec<&DnsRecord> = records
            .iter()
            .filter(|existing| record_matches(existing, record))
            .collect();

        tracing::debug!(
            zone = %record.zone,
            name = %record.absolute_name(),
            zone_records = records.len(),
            matching_records = matching.len(),
            "matched ACME challenge TXT records for cleanup"
        );

        if matching.is_empty() {
            tracing::debug!(
                zone = %record.zone,
                name = %record.absolute_name(),
                "no matching TXT record to clean up"
            );
            return Ok(());
        }

        for existing in matching {
            match self.client.delete_record(&record.zone, &existing.id).await {
                Ok(()) => tracing::info!(
                    zone = %record.zone,
                    name = %record.absolute_name(),
                    record_id = %sanitize_log_value(&existing.id, 128),
                    "deleted ACME challenge TXT record"
                ),
                Err(NordNameError::Http { status: 404, .. }) => tracing::warn!(
                    zone = %record.zone,
                    record_id = %sanitize_log_value(&existing.id, 128),
                    "TXT record disappeared before cleanup; treating it as already gone"
                ),
                Err(error) => return Err(provider_error(error)),
            }
        }
        Ok(())
    }
}

#[async_trait]
impl DnsProvider for NordNameProvider {
    fn name(&self) -> &str {
        "nordname"
    }

    async fn present(&self, record: &TxtRecord) -> Result<(), ProviderError> {
        let key = lock_key(record);
        self.locks.run(&key, || self.present_locked(record)).await
    }

    async fn cleanup(&self, record: &TxtRecord) -> Result<(), ProviderError> {
        let key = lock_key(record);
        self.locks.run(&key, || self.cleanup_locked(record)).await
    }
}

fn provider_error(error: NordNameError) -> ProviderError {
    if error.is_auth_error() {
        ProviderError::Credentials(error.to_string())
    } else {
        ProviderError::Request(error.to_string())
    }
}

fn lock_key(record: &TxtRecord) -> String {
    format!("{}\u{1f}{}\u{1f}{}", record.zone, record.name, record.value)
}

fn record_matches(existing: &DnsRecord, expected: &TxtRecord) -> bool {
    existing.record_type.eq_ignore_ascii_case("TXT")
        && name_matches(&existing.name, expected)
        && normalise_txt_content(&existing.content) == expected.value
}

fn name_matches(returned: &str, expected: &TxtRecord) -> bool {
    let returned = returned.trim().trim_end_matches('.').to_ascii_lowercase();
    if returned == expected.name || returned == expected.fqdn {
        return true;
    }
    if expected.name == "@" {
        return returned == expected.zone;
    }
    returned == format!("{}.{}", expected.name, expected.zone)
}

/// NordName's API returns TXT content unquoted, but some providers (and some
/// APIs) wrap it in quotes. Compare on the logical value.
fn normalise_txt_content(input: &str) -> String {
    let trimmed = input.trim();
    let unquoted = if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    unquoted.replace("\\\"", "\"").replace("\\\\", "\\")
}

/// Per-record async locks keep duplicate `present` calls in one process from
/// racing between `get_zone` and `add_dns_record`. The deployment runs one
/// replica; distributed locking is intentionally out of scope.
#[derive(Default, Clone)]
struct KeyedLocks {
    inner: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
}

impl std::fmt::Debug for KeyedLocks {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len();
        formatter
            .debug_struct("KeyedLocks")
            .field("entries", &count)
            .finish()
    }
}

impl KeyedLocks {
    async fn run<F, Fut, T>(&self, key: &str, operation: F) -> T
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = T>,
    {
        let lock = {
            let mut map = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if map.len() > 1_024 {
                map.retain(|_, value| Arc::strong_count(value) > 1);
            }
            map.entry(key.to_owned()).or_default().clone()
        };
        let _guard = lock.lock().await;
        operation().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalises_quoted_txt_content() {
        assert_eq!(normalise_txt_content("abc123"), "abc123");
        assert_eq!(normalise_txt_content("  abc123  "), "abc123");
        assert_eq!(normalise_txt_content("\"abc123\""), "abc123");
        assert_eq!(normalise_txt_content("\"a\\\"b\""), "a\"b");
    }

    #[test]
    fn matches_relative_absolute_and_apex_names() {
        let record = TxtRecord::new(
            "_acme-challenge.www.example.com",
            "example.com",
            "value",
            60,
        )
        .unwrap();
        assert!(name_matches("_acme-challenge.www", &record));
        assert!(name_matches("_ACME-Challenge.WWW", &record));
        assert!(name_matches("_acme-challenge.www.example.com.", &record));
        assert!(!name_matches("_acme-challenge", &record));
        assert!(!name_matches("other", &record));

        let apex = TxtRecord::new("example.com", "example.com", "value", 60).unwrap();
        assert!(name_matches("@", &apex));
        assert!(name_matches("example.com", &apex));
    }

    #[test]
    fn matches_only_txt_records_with_the_same_value() {
        let expected =
            TxtRecord::new("_acme-challenge.example.com", "example.com", "value", 60).unwrap();
        let matching = DnsRecord {
            id: "1".to_owned(),
            name: "_acme-challenge".to_owned(),
            record_type: "TXT".to_owned(),
            ttl: 60.0,
            content: "value".to_owned(),
        };
        assert!(record_matches(&matching, &expected));

        let other_value = DnsRecord {
            content: "other".to_owned(),
            ..matching.clone()
        };
        assert!(!record_matches(&other_value, &expected));

        let other_type = DnsRecord {
            record_type: "CNAME".to_owned(),
            ..matching
        };
        assert!(!record_matches(&other_type, &expected));
    }

    #[test]
    fn debug_does_not_leak_the_api_key() {
        let config = NordNameConfig::new(
            "super-secret-key",
            url::Url::parse("https://api.nordname.fi/api/v3").unwrap(),
        );
        let debug = format!("{config:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("super-secret-key"));
    }
}
