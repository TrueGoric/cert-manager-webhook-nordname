//! Request authentication and authorization for the webhook's HTTP surface.
//!
//! cert-manager reaches the webhook through the Kubernetes API server. The
//! kube-apiserver authenticates the caller, removes the original credentials,
//! and proxies the request to the aggregated API service over mTLS. It
//! identifies the caller in the request-header (`X-Remote-*`) headers and
//! presents its own `front-proxy-client` certificate signed by the
//! `requestheader-client-ca-file` from `kube-system/extension-apiserver-authentication`.
//!
//! The TLS listener verifies the proxy client certificate chain against that
//! CA. This module checks the certificate common name against
//! `requestheader-allowed-names`, extracts the forwarded identity from the
//! configured headers, and asks the API server with SubjectAccessReview
//! whether that caller may `create` the solver resource.
//!
//! `AUTH_MODE=disabled` exists only for local development and unit tests. It
//! must never be used in a cluster that accepts untrusted workloads.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::http::{HeaderMap, HeaderName};
use reqwest::{Certificate, Client};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use thiserror::Error;
use url::Url;
use x509_parser::parse_x509_certificate;

use crate::logging::sanitize_log_value;

const MAX_AUTH_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_CA_BUNDLE_BYTES: usize = 1024 * 1024;
const MAX_SERVICE_ACCOUNT_TOKEN_BYTES: usize = 16 * 1024;
const MAX_USERNAME_BYTES: usize = 512;
const MAX_GROUP_BYTES: usize = 512;
const MAX_UID_BYTES: usize = 512;
const MAX_GROUPS: usize = 256;
const MAX_HEADER_LIST_ITEMS: usize = 32;
const MAX_HEADER_NAME_BYTES: usize = 128;
const MAX_COMMON_NAME_BYTES: usize = 256;

/// Namespace and name of the ConfigMap where kube-apiserver publishes its
/// delegated request-header authentication settings.
pub const EXTENSION_APISERVER_AUTHENTICATION_NAMESPACE: &str = "kube-system";
pub const EXTENSION_APISERVER_AUTHENTICATION_CONFIGMAP: &str = "extension-apiserver-authentication";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub username: String,
    pub groups: Vec<String>,
    pub uid: Option<String>,
}

/// HTTP request data relevant to caller authentication.
#[derive(Debug, Clone, Copy)]
pub struct CallerRequest<'a> {
    /// DER-encoded leaf certificate presented by the TLS client, when the
    /// listener verified a client certificate for this connection.
    pub client_certificate: Option<&'a [u8]>,
    /// Request headers, including the kube-apiserver request-header identity.
    pub headers: &'a HeaderMap,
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
    async fn authorize(&self, request: &CallerRequest<'_>) -> Result<Identity, AuthError>;
}

/// Development-only authorizer. The configuration parser requires an explicit
/// `AUTH_MODE=disabled`, and main logs a warning when it is used.
#[derive(Debug, Clone, Copy, Default)]
pub struct DisabledAuthorizer;

#[async_trait]
impl RequestAuthorizer for DisabledAuthorizer {
    async fn authorize(&self, _request: &CallerRequest<'_>) -> Result<Identity, AuthError> {
        Ok(Identity {
            username: "auth-disabled".to_owned(),
            groups: Vec::new(),
            uid: None,
        })
    }
}

/// Request-header identity settings published by kube-apiserver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestHeaderConfig {
    username_headers: Vec<HeaderName>,
    uid_headers: Vec<HeaderName>,
    group_headers: Vec<HeaderName>,
    allowed_names: Vec<String>,
}

impl RequestHeaderConfig {
    /// Parse the relevant keys from `kube-system/extension-apiserver-authentication`.
    /// Returns the parsed settings and the PEM-encoded `requestheader-client-ca-file`.
    pub fn from_extension_apiserver_authentication(
        data: &BTreeMap<String, String>,
    ) -> Result<(Self, Vec<u8>), AuthError> {
        let ca_pem = data
            .get("requestheader-client-ca-file")
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                AuthError::Unavailable(
                    "extension-apiserver-authentication has no requestheader-client-ca-file"
                        .to_owned(),
                )
            })?;
        if ca_pem.len() > MAX_CA_BUNDLE_BYTES {
            return Err(AuthError::Unavailable(format!(
                "requestheader-client-ca-file is larger than {MAX_CA_BUNDLE_BYTES} bytes"
            )));
        }

        let allowed_names = parse_string_list(data, "requestheader-allowed-names", &[])?;
        for name in &allowed_names {
            validate_common_name_entry(name)?;
        }

        let username_headers =
            parse_header_list(data, "requestheader-username-headers", &["X-Remote-User"])?;
        if username_headers.is_empty() {
            return Err(AuthError::Unavailable(
                "requestheader-username-headers must not be empty".to_owned(),
            ));
        }
        let uid_headers = parse_header_list(data, "requestheader-uid-headers", &["X-Remote-Uid"])?;
        let group_headers =
            parse_header_list(data, "requestheader-group-headers", &["X-Remote-Group"])?;

        Ok((
            Self {
                username_headers,
                uid_headers,
                group_headers,
                allowed_names,
            },
            ca_pem.as_bytes().to_vec(),
        ))
    }

    fn extract_identity(
        &self,
        headers: &HeaderMap,
        client_certificate_common_name: &str,
    ) -> Result<Identity, AuthError> {
        if !self.allowed_names.is_empty()
            && !self
                .allowed_names
                .iter()
                .any(|allowed| allowed == client_certificate_common_name)
        {
            return Err(AuthError::Unauthenticated(
                "the client certificate is not an allowed request-header proxy".to_owned(),
            ));
        }

        let username = self
            .username_headers
            .iter()
            .find_map(|header| {
                headers
                    .get(header)
                    .and_then(|value| value.to_str().ok())
                    .filter(|value| !value.is_empty())
            })
            .ok_or_else(|| AuthError::Unauthenticated("missing forwarded user header".to_owned()))?
            .to_owned();
        validate_forwarded_value("forwarded username", &username, MAX_USERNAME_BYTES)?;

        let mut groups = Vec::new();
        for header in &self.group_headers {
            for value in headers.get_all(header) {
                let value = value.to_str().map_err(|_| {
                    AuthError::Unauthenticated(
                        "the forwarded group header is not valid UTF-8".to_owned(),
                    )
                })?;
                if value.is_empty() {
                    continue;
                }
                validate_forwarded_value("forwarded group", value, MAX_GROUP_BYTES)?;
                if groups.len() >= MAX_GROUPS {
                    return Err(AuthError::Unauthenticated(
                        "too many forwarded groups".to_owned(),
                    ));
                }
                if !groups.iter().any(|existing| existing == value) {
                    groups.push(value.to_owned());
                }
            }
        }

        let uid = self
            .uid_headers
            .iter()
            .find_map(|header| {
                headers
                    .get(header)
                    .and_then(|value| value.to_str().ok())
                    .filter(|value| !value.is_empty())
            })
            .map(str::to_owned);
        if let Some(uid) = &uid {
            validate_forwarded_value("forwarded uid", uid, MAX_UID_BYTES)?;
        }

        Ok(Identity {
            username,
            groups,
            uid,
        })
    }
}

/// Authorizes a request by checking the verified kube-apiserver proxy
/// certificate, reading the forwarded identity headers, and checking `create`
/// on the solver resource with SubjectAccessReview.
#[derive(Debug, Clone)]
pub struct KubernetesAuthorizer {
    http: Client,
    api_url: Url,
    token_file: PathBuf,
    group_name: String,
    resource_name: String,
    request_header: RequestHeaderConfig,
}

impl KubernetesAuthorizer {
    /// Build an authorizer with explicit request-header settings. Prefer
    /// [`Self::from_cluster`] in production so the CA and allowed names come
    /// from the cluster's `extension-apiserver-authentication` ConfigMap.
    pub fn new(
        api_url: Url,
        ca_pem: Option<Vec<u8>>,
        token_file: PathBuf,
        group_name: String,
        resource_name: String,
        request_header: RequestHeaderConfig,
    ) -> Result<Self, AuthError> {
        let http = build_http_client(ca_pem.as_deref())?;
        Ok(Self {
            http,
            api_url,
            token_file,
            group_name,
            resource_name,
            request_header,
        })
    }

    /// Load the delegated request-header settings from the API server and
    /// build the authorizer.
    ///
    /// Returns the authorizer and the PEM-encoded `requestheader-client-ca-file`
    /// that the TLS listener must use to verify the kube-apiserver proxy client
    /// certificate.
    pub async fn from_cluster(
        api_url: Url,
        ca_pem: Option<Vec<u8>>,
        token_file: PathBuf,
        group_name: String,
        resource_name: String,
    ) -> Result<(Self, Vec<u8>), AuthError> {
        let http = build_http_client(ca_pem.as_deref())?;
        let service_token = read_service_account_token(&token_file).await?;
        let path = format!(
            "api/v1/namespaces/{EXTENSION_APISERVER_AUTHENTICATION_NAMESPACE}/configmaps/{EXTENSION_APISERVER_AUTHENTICATION_CONFIGMAP}"
        );
        let url = api_url
            .join(&path)
            .map_err(|e| AuthError::Unavailable(format!("invalid Kubernetes API URL: {e}")))?;
        let started = Instant::now();
        let response = http
            .get(url)
            .bearer_auth(&service_token)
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
            path = %sanitize_log_value(&path, 256),
            status = status.as_u16(),
            elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            "Kubernetes API request completed"
        );
        if !status.is_success() {
            return Err(AuthError::Unavailable(format!(
                "Kubernetes API returned HTTP {status} while reading {EXTENSION_APISERVER_AUTHENTICATION_CONFIGMAP}"
            )));
        }
        let configmap: ConfigMapResponse = serde_json::from_slice(&body).map_err(|e| {
            AuthError::Unavailable(format!(
                "invalid {EXTENSION_APISERVER_AUTHENTICATION_CONFIGMAP} ConfigMap: {e}"
            ))
        })?;
        let data = configmap.data.ok_or_else(|| {
            AuthError::Unavailable(format!(
                "{EXTENSION_APISERVER_AUTHENTICATION_CONFIGMAP} ConfigMap has no data"
            ))
        })?;
        let (request_header, client_ca_pem) =
            RequestHeaderConfig::from_extension_apiserver_authentication(&data)?;
        let authorizer = Self {
            http,
            api_url,
            token_file,
            group_name,
            resource_name,
            request_header,
        };
        Ok((authorizer, client_ca_pem))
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

fn build_http_client(ca_pem: Option<&[u8]>) -> Result<Client, AuthError> {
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
        let certificates = Certificate::from_pem_bundle(ca_pem)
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
    builder
        .build()
        .map_err(|e| AuthError::Unavailable(format!("could not build auth client: {e}")))
}

async fn read_service_account_token(token_file: &Path) -> Result<String, AuthError> {
    let metadata = tokio::fs::metadata(token_file).await.map_err(|e| {
        AuthError::Unavailable(format!(
            "could not inspect service account token {}: {e}",
            token_file.display()
        ))
    })?;
    if metadata.len() > MAX_SERVICE_ACCOUNT_TOKEN_BYTES as u64 {
        return Err(AuthError::Unavailable(format!(
            "the service account token file is larger than {MAX_SERVICE_ACCOUNT_TOKEN_BYTES} bytes"
        )));
    }
    let token = tokio::fs::read_to_string(token_file).await.map_err(|e| {
        AuthError::Unavailable(format!(
            "could not read service account token {}: {e}",
            token_file.display()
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

fn parse_string_list(
    data: &BTreeMap<String, String>,
    key: &str,
    default: &[&str],
) -> Result<Vec<String>, AuthError> {
    let Some(raw) = data
        .get(key)
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
    else {
        return Ok(default.iter().map(|value| (*value).to_owned()).collect());
    };
    let values: Vec<String> = serde_json::from_str(raw)
        .map_err(|_| AuthError::Unavailable(format!("{key} is not a JSON string array")))?;
    if values.len() > MAX_HEADER_LIST_ITEMS {
        return Err(AuthError::Unavailable(format!(
            "{key} has more than {MAX_HEADER_LIST_ITEMS} entries"
        )));
    }
    for value in &values {
        if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
            return Err(AuthError::Unavailable(format!(
                "{key} contains an invalid entry"
            )));
        }
    }
    Ok(values)
}

fn parse_header_list(
    data: &BTreeMap<String, String>,
    key: &str,
    default: &[&str],
) -> Result<Vec<HeaderName>, AuthError> {
    let values = parse_string_list(data, key, default)?;
    let mut headers = Vec::with_capacity(values.len());
    for value in values {
        if value.len() > MAX_HEADER_NAME_BYTES {
            return Err(AuthError::Unavailable(format!(
                "{key} contains an overlong header name"
            )));
        }
        let name = HeaderName::from_bytes(value.to_ascii_lowercase().as_bytes()).map_err(|_| {
            AuthError::Unavailable(format!("{key} contains an invalid header name"))
        })?;
        headers.push(name);
    }
    Ok(headers)
}

fn validate_common_name_entry(name: &str) -> Result<(), AuthError> {
    if name.len() > MAX_COMMON_NAME_BYTES || name.chars().any(char::is_control) {
        return Err(AuthError::Unauthenticated(
            "requestheader-allowed-names contains an invalid entry".to_owned(),
        ));
    }
    Ok(())
}

fn validate_forwarded_value(name: &str, value: &str, max_bytes: usize) -> Result<(), AuthError> {
    if value.len() > max_bytes || value.chars().any(char::is_control) {
        return Err(AuthError::Unauthenticated(format!("the {name} is invalid")));
    }
    Ok(())
}

fn client_certificate_common_name(certificate_der: &[u8]) -> Result<String, AuthError> {
    let (_, certificate) = parse_x509_certificate(certificate_der).map_err(|_| {
        AuthError::Unauthenticated("the client certificate could not be parsed".to_owned())
    })?;
    let common_name = certificate
        .subject()
        .iter_common_name()
        .next()
        .and_then(|attribute| attribute.as_str().ok())
        .ok_or_else(|| {
            AuthError::Unauthenticated("the client certificate has no common name".to_owned())
        })?;
    if common_name.is_empty()
        || common_name.len() > MAX_COMMON_NAME_BYTES
        || common_name.chars().any(char::is_control)
    {
        return Err(AuthError::Unauthenticated(
            "the client certificate common name is invalid".to_owned(),
        ));
    }
    Ok(common_name.to_owned())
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
    async fn authorize(&self, request: &CallerRequest<'_>) -> Result<Identity, AuthError> {
        let certificate = request.client_certificate.ok_or_else(|| {
            AuthError::Unauthenticated("missing verified client certificate".to_owned())
        })?;
        let common_name = client_certificate_common_name(certificate)?;
        let identity = self
            .request_header
            .extract_identity(request.headers, &common_name)?;

        let service_token = read_service_account_token(&self.token_file).await?;

        let mut spec = serde_json::Map::new();
        spec.insert("user".to_owned(), json!(identity.username));
        spec.insert("groups".to_owned(), json!(identity.groups));
        if let Some(uid) = identity.uid.as_deref().filter(|uid| !uid.is_empty()) {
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
            .await?;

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
                user = %sanitize_log_value(&identity.username, 128),
                reason = %sanitize_log_value(&reason, 256),
                "SubjectAccessReview denied the caller"
            );
            return Err(AuthError::Forbidden(reason));
        }

        tracing::debug!(
            user = %sanitize_log_value(&identity.username, 128),
            "SubjectAccessReview allowed the caller"
        );
        Ok(identity)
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

#[derive(Debug, Deserialize)]
struct ConfigMapResponse {
    #[serde(default)]
    data: Option<BTreeMap<String, String>>,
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

    fn authentication_data() -> BTreeMap<String, String> {
        BTreeMap::from([
            (
                "requestheader-client-ca-file".to_owned(),
                "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n".to_owned(),
            ),
            (
                "requestheader-allowed-names".to_owned(),
                r#"["front-proxy-client"]"#.to_owned(),
            ),
            (
                "requestheader-username-headers".to_owned(),
                r#"["X-Remote-User"]"#.to_owned(),
            ),
            (
                "requestheader-group-headers".to_owned(),
                r#"["X-Remote-Group"]"#.to_owned(),
            ),
        ])
    }

    #[test]
    fn parses_request_header_configuration() {
        let (config, ca) =
            RequestHeaderConfig::from_extension_apiserver_authentication(&authentication_data())
                .expect("valid settings");
        assert!(String::from_utf8(ca).unwrap().contains("BEGIN CERTIFICATE"));
        assert_eq!(config.allowed_names, vec!["front-proxy-client".to_owned()]);
        assert_eq!(
            config.username_headers,
            vec![HeaderName::from_static("x-remote-user")]
        );
        assert_eq!(
            config.group_headers,
            vec![HeaderName::from_static("x-remote-group")]
        );
    }

    #[test]
    fn requires_the_request_header_ca() {
        let mut data = authentication_data();
        data.remove("requestheader-client-ca-file");
        let error = RequestHeaderConfig::from_extension_apiserver_authentication(&data)
            .expect_err("missing CA");
        assert!(matches!(error, AuthError::Unavailable(_)));
    }

    #[test]
    fn rejects_malformed_header_configuration() {
        let mut data = authentication_data();
        data.insert(
            "requestheader-allowed-names".to_owned(),
            "not-json".to_owned(),
        );
        assert!(matches!(
            RequestHeaderConfig::from_extension_apiserver_authentication(&data),
            Err(AuthError::Unavailable(_))
        ));

        let mut data = authentication_data();
        data.insert("requestheader-username-headers".to_owned(), "[]".to_owned());
        assert!(matches!(
            RequestHeaderConfig::from_extension_apiserver_authentication(&data),
            Err(AuthError::Unavailable(_))
        ));
    }

    #[test]
    fn extracts_the_forwarded_identity() {
        let (config, _) =
            RequestHeaderConfig::from_extension_apiserver_authentication(&authentication_data())
                .expect("valid settings");
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-remote-user",
            "system:serviceaccount:cert-manager:cert-manager"
                .parse()
                .unwrap(),
        );
        headers.append("x-remote-group", "system:serviceaccounts".parse().unwrap());
        headers.append("x-remote-group", "system:authenticated".parse().unwrap());
        headers.insert("x-remote-uid", "user-uid".parse().unwrap());

        let identity = config
            .extract_identity(&headers, "front-proxy-client")
            .expect("identity");
        assert_eq!(
            identity.username,
            "system:serviceaccount:cert-manager:cert-manager"
        );
        assert_eq!(
            identity.groups,
            vec![
                "system:serviceaccounts".to_owned(),
                "system:authenticated".to_owned()
            ]
        );
        assert_eq!(identity.uid.as_deref(), Some("user-uid"));
    }

    #[test]
    fn rejects_disallowed_proxy_names_and_missing_user_headers() {
        let (config, _) =
            RequestHeaderConfig::from_extension_apiserver_authentication(&authentication_data())
                .expect("valid settings");
        let mut headers = HeaderMap::new();
        headers.insert("x-remote-user", "alice".parse().unwrap());

        assert!(matches!(
            config.extract_identity(&headers, "not-front-proxy-client"),
            Err(AuthError::Unauthenticated(_))
        ));
        assert!(matches!(
            config.extract_identity(&HeaderMap::new(), "front-proxy-client"),
            Err(AuthError::Unauthenticated(_))
        ));
    }
}
