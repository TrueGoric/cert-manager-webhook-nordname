//! cert-manager's webhook challenge protocol.
//!
//! The controller sends a Kubernetes `ChallengePayload` through the API server
//! to `POST /apis/<group>/v1alpha1/<solverName>`. The response is another
//! `ChallengePayload` whose `response.success` tells cert-manager whether the
//! operation worked. The exact Go types are in cert-manager's
//! `pkg/acme/webhook/apis/acme/v1alpha1/types.go`.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChallengePayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<ChallengeRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<ChallengeResponse>,
}

impl ChallengePayload {
    pub fn response(api_version: impl Into<String>, response: ChallengeResponse) -> Self {
        Self {
            api_version: Some(api_version.into()),
            kind: Some("ChallengePayload".to_owned()),
            request: None,
            response: Some(response),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChallengeRequest {
    pub uid: String,
    pub action: ChallengeAction,
    #[serde(rename = "type")]
    pub challenge_type: String,
    pub dns_name: String,
    pub key: String,
    #[serde(default)]
    pub resource_namespace: String,
    #[serde(default, rename = "resolvedFQDN")]
    pub resolved_fqdn: String,
    #[serde(default)]
    pub resolved_zone: String,
    #[serde(default)]
    pub allow_ambient_credentials: bool,
    #[serde(default)]
    pub config: Option<serde_json::Value>,
}

impl std::fmt::Debug for ChallengeRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ChallengeRequest")
            .field("uid", &self.uid)
            .field("action", &self.action)
            .field("challenge_type", &self.challenge_type)
            .field("dns_name", &self.dns_name)
            .field("key", &"<redacted>")
            .field("resource_namespace", &self.resource_namespace)
            .field("resolved_fqdn", &self.resolved_fqdn)
            .field("resolved_zone", &self.resolved_zone)
            .field("allow_ambient_credentials", &self.allow_ambient_credentials)
            .field("config", &self.config)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChallengeAction {
    #[serde(rename = "Present", alias = "present")]
    Present,
    #[serde(rename = "CleanUp", alias = "cleanup", alias = "Cleanup")]
    CleanUp,
}

impl ChallengeAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Present => "Present",
            Self::CleanUp => "CleanUp",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChallengeResponse {
    pub uid: String,
    pub success: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<ChallengeStatus>,
}

impl ChallengeResponse {
    pub fn success(uid: impl Into<String>) -> Self {
        Self {
            uid: uid.into(),
            success: true,
            status: None,
        }
    }

    pub fn failure(uid: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            uid: uid.into(),
            success: false,
            status: Some(ChallengeStatus {
                status: "Failed".to_owned(),
                message: message.into(),
            }),
        }
    }
}

/// The subset of `metav1.Status` that cert-manager reads from a failed
/// webhook response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeStatus {
    pub status: String,
    pub message: String,
}

/// Optional per-Issuer webhook configuration. Unknown fields are ignored so
/// that a future cert-manager or solver config can coexist.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SolverConfig {
    /// TTL for the challenge TXT record. Defaults to the server setting.
    #[serde(default)]
    pub ttl: Option<u32>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_a_cert_manager_present_payload() {
        let payload: ChallengePayload = serde_json::from_str(
            r#"{
                    "apiVersion": "acme.example.test/v1alpha1",
                    "kind": "ChallengePayload",
                    "request": {
                        "uid": "0f9f4a1e-5f0d-4e5c-8f6a-1a2b3c4d5e6f",
                        "action": "Present",
                        "type": "dns-01",
                        "dnsName": "*.example.com",
                        "key": "ADw2sEd82DUgXcQ9hNBZThJs7zVJkR5v9JeSbAb9mZY",
                        "resourceNamespace": "cert-manager",
                        "resolvedFQDN": "_acme-challenge.example.com.",
                        "resolvedZone": "example.com.",
                        "allowAmbientCredentials": false,
                        "config": { "ttl": 300 }
                    }
                }"#,
        )
        .expect("payload decodes");

        let request = payload.request.expect("request");
        assert_eq!(request.action, ChallengeAction::Present);
        assert_eq!(request.challenge_type, "dns-01");
        assert_eq!(request.dns_name, "*.example.com");
        assert_eq!(request.resolved_fqdn, "_acme-challenge.example.com.");
        assert_eq!(request.resolved_zone, "example.com.");
        let config: SolverConfig = serde_json::from_value(request.config.unwrap()).unwrap();
        assert_eq!(config.ttl, Some(300));
    }

    #[test]
    fn accepts_lowercase_actions_and_cleanup_spellings() {
        for (raw, expected) in [
            (r#""Present""#, ChallengeAction::Present),
            (r#""present""#, ChallengeAction::Present),
            (r#""CleanUp""#, ChallengeAction::CleanUp),
            (r#""cleanup""#, ChallengeAction::CleanUp),
        ] {
            let action: ChallengeAction = serde_json::from_str(raw).unwrap();
            assert_eq!(action, expected);
        }
    }

    #[test]
    fn ignores_unknown_request_fields() {
        let request: ChallengeRequest = serde_json::from_str(
            r#"{
                    "uid": "u",
                    "action": "CleanUp",
                    "type": "dns-01",
                    "dnsName": "example.com",
                    "key": "value",
                    "resourceNamespace": "default",
                    "someFutureField": true
                }"#,
        )
        .expect("request decodes");
        assert_eq!(request.action, ChallengeAction::CleanUp);
    }

    #[test]
    fn ignores_unknown_solver_config_fields() {
        let config: SolverConfig = serde_json::from_value(serde_json::json!({
            "ttl": 600,
            "futureOption": true
        }))
        .expect("config decodes");
        assert_eq!(config.ttl, Some(600));
    }

    #[test]
    fn serialises_a_success_response_without_a_status() {
        let payload = ChallengePayload::response(
            "acme.example.test/v1alpha1",
            ChallengeResponse::success("uid"),
        );
        let value = serde_json::to_value(payload).unwrap();
        assert_eq!(value["kind"], "ChallengePayload");
        assert_eq!(value["response"]["success"], true);
        assert!(value["response"].get("status").is_none());
    }

    #[test]
    fn serialises_a_failure_response_with_a_metav1_status() {
        let payload = ChallengePayload::response(
            "acme.example.test/v1alpha1",
            ChallengeResponse::failure("uid", "boom"),
        );
        let value = serde_json::to_value(payload).unwrap();
        assert_eq!(value["response"]["success"], false);
        assert_eq!(value["response"]["status"]["status"], "Failed");
        assert_eq!(value["response"]["status"]["message"], "boom");
    }

    #[test]
    fn debug_does_not_leak_the_acme_key() {
        let request: ChallengeRequest = serde_json::from_str(
            r#"{
                    "uid": "u",
                    "action": "Present",
                    "type": "dns-01",
                    "dnsName": "example.com",
                    "key": "super-secret-key-authorization",
                    "resourceNamespace": "default",
                    "resolvedFQDN": "_acme-challenge.example.com.",
                    "resolvedZone": "example.com."
                }"#,
        )
        .unwrap();
        let debug = format!("{request:?}");
        assert!(debug.contains("_acme-challenge.example.com"));
        assert!(!debug.contains("super-secret-key-authorization"));
        assert!(debug.contains("<redacted>"));
    }
}
