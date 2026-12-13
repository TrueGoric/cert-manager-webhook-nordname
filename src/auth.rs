//! Request authentication and authorization for the webhook's direct HTTP
//! surface.
//!
//! cert-manager reaches the webhook through the Kubernetes API server, which
//! authenticates and authorizes the original request before proxying it. A
//! caller that reaches the Service ClusterIP directly bypasses that path unless
//! the webhook verifies the forwarded bearer token itself. The Kubernetes
//! authorizer does that with TokenReview and SubjectAccessReview.
//!
//! `AUTH_MODE=disabled` exists only for local development and unit tests. It
//! must never be used in a cluster that accepts untrusted workloads.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use reqwest::{Certificate, Client};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use thiserror::Error;
use url::Url;

use crate::logging::sanitize_log_value;

const MAX_AUTH_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_CA_BUNDLE_BYTES: usize = 1024 * 1024;
const MAX_SERVICE_ACCOUNT_TOKEN_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub username: String,
    pub groups: Vec<String>,
    pub uid: Option<String>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AuthError {
    #[error("unauthenticated: {0}")]
    Unauthenticated(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("authentication service unavailable: {0}")]
    Unavailable(String),
}

#[async_trait]
pub trait RequestAuthorizer: Send + Sync {
    async fn authorize(&self, authorization: Option<&str>) -> Result<Identity, AuthError>;
}

/// Development-only authorizer. The configuration parser requires an explicit
/// `AUTH_MODE=disabled`, and main logs a warning when it is used.
#[derive(Debug, Clone, Copy, Default)]
pub struct DisabledAuthorizer;

#[async_trait]
impl RequestAuthorizer for DisabledAuthorizer {
    async fn authorize(&self, _authorization: Option<&str>) -> Result<Identity, AuthError> {
        Ok(Identity {
            username: "auth-disabled".to_owned(),
            groups: Vec::new(),
            uid: None,
        })
    }
}

/// Authorizes a request by validating the forwarded bearer token with the
/// Kubernetes TokenReview API and then checking `create` on the solver
/// resource with SubjectAccessReview.
#[derive(Debug, Clone)]
pub struct KubernetesAuthorizer {
    http: Client,
    api_url: Url,
    token_file: PathBuf,
    group_name: String,
    resource_name: String,
}

impl KubernetesAuthorizer {
    pub fn new(
        api_url: Url,
        ca_pem: Option<Vec<u8>>,
        token_file: PathBuf,
        group_name: String,
        resource_name: String,
    ) -> Result<Self, AuthError> {
        let mut builder = Client::builder()
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!(
                "acme-solver/",
                env!("CARGO_PKG_VERSION"),
                " (auth)"
            ));
        if let Some(ca_pem) = ca_pem {
            if ca_pem.len() > MAX_CA_BUNDLE_BYTES {
                return Err(AuthError::Unavailable(format!(
                    "the Kubernetes CA bundle is larger than {MAX_CA_BUNDLE_BYTES} bytes"
                )));
            }
            let certificates = Certificate::from_pem_bundle(&ca_pem)
                .map_err(|e| AuthError::Unavailable(format!("invalid Kubernetes CA: {e}")))?;
            if certificates.is_empty() {
                return Err(AuthError::Unavailable(
                    "the Kubernetes CA bundle contains no certificates".to_owned(),
                ));
            }
            for certificate in certificates {
                builder = builder.add_root_certificate(certificate);
            }
        }
        let http = builder
            .build()
            .map_err(|e| AuthError::Unavailable(format!("could not build auth client: {e}")))?;

        Ok(Self {
            http,
            api_url,
            token_file,
            group_name,
            resource_name,
        })
    }

    async fn service_account_token(&self) -> Result<String, AuthError> {
        let metadata = tokio::fs::metadata(&self.token_file).await.map_err(|e| {
            AuthError::Unavailable(format!(
                "could not inspect service account token {}: {e}",
                self.token_file.display()
            ))
        })?;
        if metadata.len() > MAX_SERVICE_ACCOUNT_TOKEN_BYTES as u64 {
            return Err(AuthError::Unavailable(format!(
                "the service account token file is larger than {MAX_SERVICE_ACCOUNT_TOKEN_BYTES} bytes"
            )));
        }
        let token = tokio::fs::read_to_string(&self.token_file)
            .await
            .map_err(|e| {
                AuthError::Unavailable(format!(
                    "could not read service account token {}: {e}",
                    self.token_file.display()
                ))
            })?;
        if token.len() > MAX_SERVICE_ACCOUNT_TOKEN_BYTES {
            return Err(AuthError::Unavailable(format!(
                "the service account token is larger than {MAX_SERVICE_ACCOUNT_TOKEN_BYTES} bytes"
            )));
        }
        let token = token.trim().to_owned();
        if token.is_empty() {
            return Err(AuthError::Unavailable(
                "the service account token file is empty".to_owned(),
            ));
        }
        Ok(token)
    }

    async fn post_json<T: DeserializeOwned>(
        &self,
        path: &str,
        service_token: &str,
        body: &Value,
    ) -> Result<T, AuthError> {
        let url = self
            .api_url
            .join(path)
            .map_err(|e| AuthError::Unavailable(format!("invalid Kubernetes API URL: {e}")))?;
        let started = Instant::now();
        let response = self
            .http
            .post(url)
            .bearer_auth(service_token)
            .json(body)
            .send()
            .await
            .map_err(|error| {
                AuthError::Unavailable(format!(
                    "Kubernetes API request failed ({})",
                    transport_error_kind(&error)
                ))
            })?;

        let status = response.status();
        let body = read_limited_auth_response(response).await?;
        tracing::debug!(
            path = %sanitize_log_value(path, 256),
            status = status.as_u16(),
            elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            "Kubernetes API request completed"
        );
        if !status.is_success() {
            return Err(AuthError::Unavailable(format!(
                "Kubernetes API returned HTTP {status}"
            )));
        }
        serde_json::from_slice(&body)
            .map_err(|e| AuthError::Unavailable(format!("invalid auth response: {e}")))
    }
}

async fn read_limited_auth_response(mut response: reqwest::Response) -> Result<Vec<u8>, AuthError> {
    if let Some(length) = response.content_length()
        && length > MAX_AUTH_RESPONSE_BYTES as u64
    {
        return Err(AuthError::Unavailable(format!(
            "the Kubernetes API response is larger than {MAX_AUTH_RESPONSE_BYTES} bytes"
        )));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|error| {
        AuthError::Unavailable(format!(
            "could not read auth response ({})",
            transport_error_kind(&error)
        ))
    })? {
        if body.len().saturating_add(chunk.len()) > MAX_AUTH_RESPONSE_BYTES {
            return Err(AuthError::Unavailable(format!(
                "the Kubernetes API response is larger than {MAX_AUTH_RESPONSE_BYTES} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[async_trait]
impl RequestAuthorizer for KubernetesAuthorizer {
    async fn authorize(&self, authorization: Option<&str>) -> Result<Identity, AuthError> {
        let caller_token = bearer_token(authorization)?;
        let service_token = self.service_account_token().await?;

        let review: TokenReviewResponse = self
            .post_json(
                "apis/authentication.k8s.io/v1/tokenreviews",
                &service_token,
                &json!({
                    "apiVersion": "authentication.k8s.io/v1",
                    "kind": "TokenReview",
                    "spec": { "token": caller_token }
                }),
            )
            .await
            .map_err(|error| redact_auth_error(error, &caller_token))?;

        let status = review
            .status
            .ok_or_else(|| AuthError::Unavailable("TokenReview returned no status".to_owned()))?;
        if !status.authenticated {
            return Err(AuthError::Unauthenticated(
                status
                    .error
                    .filter(|error| !error.is_empty())
                    .unwrap_or_else(|| "the token is not authenticated".to_owned()),
            ));
        }
        let user = status
            .user
            .ok_or_else(|| AuthError::Unauthenticated("TokenReview returned no user".to_owned()))?;
        if user.username.is_empty() {
            return Err(AuthError::Unauthenticated(
                "TokenReview returned an empty username".to_owned(),
            ));
        }
        tracing::debug!(
            user = %sanitize_log_value(&user.username, 128),
            groups = user.groups.len(),
            "TokenReview authenticated the caller"
        );

        let mut spec = serde_json::Map::new();
        spec.insert("user".to_owned(), json!(user.username));
        spec.insert("groups".to_owned(), json!(user.groups));
        if let Some(uid) = user.uid.as_deref().filter(|uid| !uid.is_empty()) {
            spec.insert("uid".to_owned(), json!(uid));
        }
        spec.insert(
            "resourceAttributes".to_owned(),
            json!({
                "group": self.group_name,
                "resource": self.resource_name,
                "verb": "create"
            }),
        );

        let review: SubjectAccessReviewResponse = self
            .post_json(
                "apis/authorization.k8s.io/v1/subjectaccessreviews",
                &service_token,
                &json!({
                    "apiVersion": "authorization.k8s.io/v1",
                    "kind": "SubjectAccessReview",
                    "spec": spec
                }),
            )
            .await
            .map_err(|error| redact_auth_error(error, &caller_token))?;

        let status = review.status.ok_or_else(|| {
            AuthError::Unavailable("SubjectAccessReview returned no status".to_owned())
        })?;
        if let Some(error) = status.evaluation_error.filter(|error| !error.is_empty()) {
            return Err(AuthError::Unavailable(format!(
                "SubjectAccessReview evaluation failed: {error}"
            )));
        }
        if !status.allowed {
            let reason = status
                .reason
                .filter(|reason| !reason.is_empty())
                .unwrap_or_else(|| "the caller cannot create the solver resource".to_owned());
            tracing::warn!(
                user = %sanitize_log_value(&user.username, 128),
                reason = %sanitize_log_value(&reason, 256),
                "SubjectAccessReview denied the caller"
            );
            return Err(AuthError::Forbidden(reason));
        }

        tracing::debug!(
            user = %sanitize_log_value(&user.username, 128),
            "SubjectAccessReview allowed the caller"
        );
        Ok(Identity {
            username: user.username,
            groups: user.groups,
            uid: user.uid,
        })
    }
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

fn redact_auth_error(error: AuthError, secret: &str) -> AuthError {
    if secret.is_empty() {
        return error;
    }
    let redact = |message: String| message.replace(secret, "[REDACTED]");
    match error {
        AuthError::Unauthenticated(message) => AuthError::Unauthenticated(redact(message)),
        AuthError::Forbidden(message) => AuthError::Forbidden(redact(message)),
        AuthError::Unavailable(message) => AuthError::Unavailable(redact(message)),
    }
}

fn bearer_token(authorization: Option<&str>) -> Result<String, AuthError> {
    let value = authorization
        .ok_or_else(|| AuthError::Unauthenticated("missing Authorization header".to_owned()))?;
    if value.len() > 16 * 1024 {
        return Err(AuthError::Unauthenticated(
            "the Authorization header is too large".to_owned(),
        ));
    }
    let (scheme, token) = value.split_once(' ').ok_or_else(|| {
        AuthError::Unauthenticated("the Authorization header must be `Bearer <token>`".to_owned())
    })?;
    if !scheme.eq_ignore_ascii_case("Bearer")
        || token.is_empty()
        || token
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err(AuthError::Unauthenticated(
            "the Authorization header must be `Bearer <token>`".to_owned(),
        ));
    }
    Ok(token.to_owned())
}

#[derive(Debug, Deserialize)]
struct TokenReviewResponse {
    #[serde(default)]
    status: Option<TokenReviewStatus>,
}

#[derive(Debug, Deserialize)]
struct TokenReviewStatus {
    #[serde(default)]
    authenticated: bool,
    #[serde(default)]
    user: Option<TokenReviewUser>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TokenReviewUser {
    #[serde(default)]
    username: String,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    uid: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SubjectAccessReviewResponse {
    #[serde(default)]
    status: Option<SubjectAccessReviewStatus>,
}

#[derive(Debug, Deserialize)]
struct SubjectAccessReviewStatus {
    #[serde(default)]
    allowed: bool,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default, rename = "evaluationError")]
    evaluation_error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bearer_tokens() {
        assert_eq!(bearer_token(Some("Bearer abc.def")).unwrap(), "abc.def");
        assert_eq!(bearer_token(Some("bearer abc")).unwrap(), "abc");
        assert!(matches!(
            bearer_token(None),
            Err(AuthError::Unauthenticated(_))
        ));
        assert!(matches!(
            bearer_token(Some("Basic abc")),
            Err(AuthError::Unauthenticated(_))
        ));
        assert!(matches!(
            bearer_token(Some("Bearer a b")),
            Err(AuthError::Unauthenticated(_))
        ));
        assert!(matches!(
            bearer_token(Some("Bearer abc\u{7f}def")),
            Err(AuthError::Unauthenticated(_))
        ));
        assert!(matches!(
            bearer_token(Some("Bearer abc\0def")),
            Err(AuthError::Unauthenticated(_))
        ));
    }

    #[test]
    fn redacts_tokens_from_auth_errors() {
        let error = redact_auth_error(
            AuthError::Unavailable("request token abc failed".to_owned()),
            "abc",
        );
        let message = error.to_string();
        assert!(!message.contains("abc"));
        assert!(message.contains("[REDACTED]"));
    }
}
