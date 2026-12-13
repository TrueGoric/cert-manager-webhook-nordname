//! DNS provider abstraction.
//!
//! The solver does not know anything about registrars. A provider receives a
//! [`TxtRecord`] (zone, relative name, value, TTL) and must implement the two
//! idempotent operations cert-manager needs: `present` and `cleanup`.

pub mod nordname;
mod registry;

use async_trait::async_trait;
use thiserror::Error;

pub use registry::{ProviderRegistry, RegistryError};

/// A DNS-01 TXT record, normalised for provider use.
#[derive(Clone, PartialEq, Eq)]
pub struct TxtRecord {
    /// Challenge FQDN without the trailing dot, e.g.
    /// `_acme-challenge.example.com`.
    pub fqdn: String,
    /// Authoritative zone without the trailing dot, e.g. `example.com`.
    pub zone: String,
    /// Name relative to the zone, e.g. `_acme-challenge` or `@` at the apex.
    pub name: String,
    /// TXT record value (the ACME key authorisation digest).
    pub value: String,
    pub ttl: u32,
}

impl std::fmt::Debug for TxtRecord {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TxtRecord")
            .field("fqdn", &self.fqdn)
            .field("zone", &self.zone)
            .field("name", &self.name)
            .field("value", &"<redacted>")
            .field("ttl", &self.ttl)
            .finish()
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RecordError {
    #[error("the challenge FQDN is empty")]
    EmptyFqdn,
    #[error("the resolved zone is empty; cert-manager must provide resolvedZone")]
    EmptyZone,
    #[error("invalid DNS name {name:?}: {reason}")]
    InvalidName { name: String, reason: String },
    #[error(
        "the challenge FQDN {fqdn:?} is not inside the resolved zone {zone:?}; \
         check the cert-manager DNS01 self-check and the delegated zone configuration"
    )]
    OutsideZone { fqdn: String, zone: String },
    #[error("the TXT value is empty")]
    EmptyValue,
    #[error("the TXT value is invalid: {0}")]
    InvalidValue(String),
}

impl TxtRecord {
    /// Build a record from the values cert-manager supplies.    ///
    /// `fqdn` is normally `ChallengeRequest.resolvedFQDN` and `zone` is
    /// `ChallengeRequest.resolvedZone`. Both may contain a trailing dot.
    pub fn new(fqdn: &str, zone: &str, value: &str, ttl: u32) -> Result<Self, RecordError> {
        if fqdn.trim().trim_end_matches('.').is_empty() {
            return Err(RecordError::EmptyFqdn);
        }
        if zone.trim().trim_end_matches('.').is_empty() {
            return Err(RecordError::EmptyZone);
        }
        let fqdn = normalise_dns_name(fqdn)?;
        let zone = normalise_dns_name(zone)?;
        validate_value(value)?;

        let name = if fqdn == zone {
            "@".to_owned()
        } else {
            match fqdn.strip_suffix(&format!(".{zone}")) {
                Some(prefix) if !prefix.is_empty() => prefix.to_owned(),
                _ => {
                    return Err(RecordError::OutsideZone { fqdn, zone });
                }
            }
        };

        Ok(Self {
            fqdn,
            zone,
            name,
            value: value.to_owned(),
            ttl,
        })
    }

    /// The absolute record name with a trailing dot, useful for logs.
    pub fn absolute_name(&self) -> String {
        if self.name == "@" {
            format!("{}.", self.zone)
        } else {
            format!("{}.{}.", self.name, self.zone)
        }
    }
}

/// Normalise a zone name for configuration and policy checks.
pub fn normalise_zone(input: &str) -> Result<String, RecordError> {
    if input.trim().trim_end_matches('.').is_empty() {
        return Err(RecordError::EmptyZone);
    }
    normalise_dns_name(input)
}

fn normalise_dns_name(input: &str) -> Result<String, RecordError> {
    let trimmed = input.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Err(RecordError::EmptyFqdn);
    }
    let name = trimmed.to_ascii_lowercase();
    if name.len() > 253 {
        return Err(RecordError::InvalidName {
            name,
            reason: "names are limited to 253 octets".to_owned(),
        });
    }
    for label in name.split('.') {
        if label.is_empty() {
            return Err(RecordError::InvalidName {
                name: name.clone(),
                reason: "empty label".to_owned(),
            });
        }
        if label.len() > 63 {
            return Err(RecordError::InvalidName {
                name: name.clone(),
                reason: format!("label {label:?} is longer than 63 octets"),
            });
        }
        let valid = label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !valid {
            return Err(RecordError::InvalidName {
                name: name.clone(),
                reason: format!("label {label:?} contains characters outside [a-z0-9_-]"),
            });
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(RecordError::InvalidName {
                name: name.clone(),
                reason: format!("label {label:?} starts or ends with a hyphen"),
            });
        }
    }
    Ok(name)
}

fn validate_value(value: &str) -> Result<(), RecordError> {
    if value.is_empty() {
        return Err(RecordError::EmptyValue);
    }
    if value.len() > 255 {
        return Err(RecordError::InvalidValue(
            "TXT values are limited to 255 octets".to_owned(),
        ));
    }
    if !value.is_ascii() {
        return Err(RecordError::InvalidValue(
            "the ACME key authorisation must be ASCII".to_owned(),
        ));
    }
    if value
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b'"')
    {
        return Err(RecordError::InvalidValue(
            "control characters, whitespace and double quotes are not allowed".to_owned(),
        ));
    }
    Ok(())
}

/// Provider-facing error. Concrete clients translate their own API errors into
/// these variants so the webhook layer does not depend on a specific registrar.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProviderError {
    #[error("DNS provider request failed: {0}")]
    Request(String),
    #[error("DNS provider returned an invalid response: {0}")]
    Response(String),
    #[error("DNS provider credentials are invalid or missing: {0}")]
    Credentials(String),
    #[error("DNS provider configuration is invalid: {0}")]
    Config(String),
}

/// A DNS registrar integration.
///
/// Implementations must be idempotent:
/// * `present` may be called more than once for the same record.
/// * `cleanup` must succeed when the record is already gone.
/// * `cleanup` must only remove records whose name *and* value match, because
///   several ACME validations for the same name can coexist.
#[async_trait]
pub trait DnsProvider: Send + Sync {
    /// Solver name used in the cert-manager Issuer and in the webhook path.
    fn name(&self) -> &str;

    async fn present(&self, record: &TxtRecord) -> Result<(), ProviderError>;

    async fn cleanup(&self, record: &TxtRecord) -> Result<(), ProviderError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_a_relative_name_for_a_subdomain() {
        let record = TxtRecord::new(
            "_acme-challenge.www.example.com.",
            "example.com.",
            "abc_DEF-123",
            300,
        )
        .expect("valid record");
        assert_eq!(record.fqdn, "_acme-challenge.www.example.com");
        assert_eq!(record.zone, "example.com");
        assert_eq!(record.name, "_acme-challenge.www");
        assert_eq!(record.absolute_name(), "_acme-challenge.www.example.com.");
    }

    #[test]
    fn handles_the_zone_apex() {
        let record = TxtRecord::new("_acme-challenge.example.com", "example.com", "value", 60)
            .expect("valid record");
        assert_eq!(record.name, "_acme-challenge");
    }

    #[test]
    fn treats_an_fqdn_equal_to_the_zone_as_the_apex() {
        let record =
            TxtRecord::new("example.com.", "example.com.", "value", 60).expect("valid record");
        assert_eq!(record.name, "@");
        assert_eq!(record.absolute_name(), "example.com.");
    }

    #[test]
    fn lowercases_names() {
        let record = TxtRecord::new(
            "_ACME-Challenge.WWW.Example.COM.",
            "Example.Com.",
            "value",
            60,
        )
        .expect("valid record");
        assert_eq!(record.fqdn, "_acme-challenge.www.example.com");
        assert_eq!(record.zone, "example.com");
        assert_eq!(record.name, "_acme-challenge.www");
    }

    #[test]
    fn rejects_a_fqdn_outside_the_zone() {
        let err = TxtRecord::new("_acme-challenge.example.net.", "example.com.", "value", 60)
            .expect_err("mismatched zone");
        assert!(matches!(err, RecordError::OutsideZone { .. }));
    }

    #[test]
    fn does_not_treat_a_suffix_label_as_the_zone() {
        let err = TxtRecord::new(
            "_acme-challenge.notexample.com.",
            "example.com.",
            "value",
            60,
        )
        .expect_err("suffix is not a label boundary");
        assert!(matches!(err, RecordError::OutsideZone { .. }));
    }

    #[test]
    fn rejects_empty_and_invalid_values() {
        assert!(matches!(
            TxtRecord::new("_acme-challenge.example.com", "example.com", "", 60),
            Err(RecordError::EmptyValue)
        ));
        assert!(matches!(
            TxtRecord::new(
                "_acme-challenge.example.com",
                "example.com",
                "bad value",
                60
            ),
            Err(RecordError::InvalidValue(_))
        ));
        assert!(matches!(
            TxtRecord::new(
                "_acme-challenge.example.com",
                "example.com",
                "quote\"value",
                60
            ),
            Err(RecordError::InvalidValue(_))
        ));
    }

    #[test]
    fn rejects_invalid_names() {
        assert!(matches!(
            TxtRecord::new("", "example.com", "value", 60),
            Err(RecordError::EmptyFqdn)
        ));
        assert!(matches!(
            TxtRecord::new("_acme..challenge.example.com", "example.com", "value", 60),
            Err(RecordError::InvalidName { .. })
        ));
        assert!(matches!(
            TxtRecord::new("_acme challenge.example.com", "example.com", "value", 60),
            Err(RecordError::InvalidName { .. })
        ));
    }

    #[test]
    fn requires_a_resolved_zone() {
        let err = TxtRecord::new("_acme-challenge.example.com", "", "value", 60).unwrap_err();
        assert_eq!(err, RecordError::EmptyZone);
    }

    #[test]
    fn debug_does_not_leak_the_txt_value() {
        let record = TxtRecord::new(
            "_acme-challenge.example.com",
            "example.com",
            "secret-value",
            60,
        )
        .unwrap();
        let debug = format!("{record:?}");
        assert!(debug.contains("_acme-challenge.example.com"));
        assert!(!debug.contains("secret-value"));
        assert!(debug.contains("<redacted>"));
    }
}
