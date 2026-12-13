use serde::{Deserialize, Serialize};

/// A DNS record as returned by NordName's `get_dns_zone` and
/// `add_dns_record` endpoints.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct DnsRecord {
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub record_type: String,
    #[serde(default)]
    pub ttl: f64,
    pub content: String,
}

/// The error body documented by the NordName API.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ApiError {
    pub status: u16,
    pub detail: String,
    #[serde(default)]
    pub error_code: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_a_record_with_numeric_boolean_fields() {
        let record: DnsRecord = serde_json::from_str(
            r#"{
                    "id": "abcde12345",
                    "name": "_acme-challenge",
                    "type": "TXT",
                    "ttl": 3600,
                    "content": "ADw2sEd82DUgXcQ9hNBZThJs7zVJkR5v9JeSbAb9mZY",
                    "locked": 0,
                    "is_dynamic": 0
                }"#,
        )
        .expect("record decodes");
        assert_eq!(record.id, "abcde12345");
        assert_eq!(record.record_type, "TXT");
        assert_eq!(record.ttl, 3600.0);
    }

    #[test]
    fn decodes_an_api_error() {
        let error: ApiError = serde_json::from_str(
            r#"{"status":400,"detail":"Reason of failure","error_code":"no_customer"}"#,
        )
        .expect("error decodes");
        assert_eq!(error.status, 400);
        assert_eq!(error.error_code.as_deref(), Some("no_customer"));
    }
}
