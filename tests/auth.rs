use std::collections::BTreeMap;
use std::path::PathBuf;

use axum::http::HeaderMap;
use serde_json::json;
use tempfile::TempDir;
use url::Url;
use wiremock::matchers::{body_partial_json, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use acme_solver::auth::{
    AuthError, CallerRequest, KubernetesAuthorizer, RequestAuthorizer, RequestHeaderConfig,
};

const FRONT_PROXY_CERT_DER: &[u8] = &[
    48, 130, 1, 171, 48, 130, 1, 49, 160, 3, 2, 1, 2, 2, 20, 16, 255, 221, 68, 48, 196, 228, 107,
    82, 165, 69, 118, 1, 87, 78, 69, 103, 83, 164, 55, 48, 10, 6, 8, 42, 134, 72, 206, 61, 4, 3, 2,
    48, 29, 49, 27, 48, 25, 6, 3, 85, 4, 3, 12, 18, 102, 114, 111, 110, 116, 45, 112, 114, 111,
    120, 121, 45, 99, 108, 105, 101, 110, 116, 48, 30, 23, 13, 50, 54, 49, 50, 50, 49, 50, 48, 50,
    55, 49, 53, 90, 23, 13, 51, 54, 49, 50, 49, 56, 50, 48, 50, 55, 49, 53, 90, 48, 29, 49, 27, 48,
    25, 6, 3, 85, 4, 3, 12, 18, 102, 114, 111, 110, 116, 45, 112, 114, 111, 120, 121, 45, 99, 108,
    105, 101, 110, 116, 48, 118, 48, 16, 6, 7, 42, 134, 72, 206, 61, 2, 1, 6, 5, 43, 129, 4, 0, 34,
    3, 98, 0, 4, 243, 73, 63, 252, 206, 220, 3, 248, 112, 218, 118, 69, 31, 136, 130, 39, 241, 43,
    91, 252, 118, 145, 44, 143, 225, 99, 44, 72, 150, 122, 21, 237, 202, 20, 222, 89, 88, 184, 10,
    145, 79, 201, 237, 48, 47, 123, 167, 173, 91, 37, 63, 1, 138, 251, 168, 76, 220, 107, 135, 130,
    42, 246, 87, 63, 190, 42, 147, 38, 40, 164, 247, 83, 134, 118, 52, 106, 11, 73, 57, 231, 110,
    25, 89, 21, 100, 219, 75, 25, 185, 188, 239, 74, 219, 90, 203, 31, 163, 50, 48, 48, 48, 29, 6,
    3, 85, 29, 14, 4, 22, 4, 20, 214, 195, 191, 249, 198, 158, 237, 204, 237, 127, 6, 126, 128,
    137, 188, 31, 238, 237, 178, 31, 48, 15, 6, 3, 85, 29, 19, 1, 1, 255, 4, 5, 48, 3, 1, 1, 255,
    48, 10, 6, 8, 42, 134, 72, 206, 61, 4, 3, 2, 3, 104, 0, 48, 101, 2, 49, 0, 235, 226, 143, 240,
    83, 112, 122, 167, 133, 146, 234, 229, 25, 63, 218, 124, 174, 253, 120, 210, 23, 89, 43, 148,
    135, 215, 39, 50, 47, 4, 155, 75, 112, 154, 177, 72, 227, 161, 233, 236, 85, 117, 189, 194,
    234, 60, 180, 167, 2, 48, 39, 112, 120, 169, 77, 81, 179, 208, 168, 38, 22, 98, 248, 75, 51,
    70, 219, 98, 30, 158, 66, 77, 213, 149, 94, 92, 180, 105, 86, 255, 60, 24, 232, 8, 79, 146, 22,
    241, 117, 95, 22, 62, 54, 181, 8, 11, 63, 173,
];

fn request_header_config() -> RequestHeaderConfig {
    let data = BTreeMap::from([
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
    ]);
    RequestHeaderConfig::from_extension_apiserver_authentication(&data)
        .unwrap()
        .0
}

fn forwarded_headers() -> HeaderMap {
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
    headers
}

fn caller<'a>(headers: &'a HeaderMap, certificate: Option<&'a [u8]>) -> CallerRequest<'a> {
    CallerRequest {
        client_certificate: certificate,
        headers,
    }
}

async fn authorizer(server: &MockServer, dir: &TempDir) -> (KubernetesAuthorizer, PathBuf) {
    let token_file = dir.path().join("token");
    std::fs::write(&token_file, "service-token\n").unwrap();
    let authorizer = KubernetesAuthorizer::new(
        Url::parse(&server.uri()).unwrap(),
        None,
        token_file.clone(),
        "acme.example.test".to_owned(),
        "nordname".to_owned(),
        request_header_config(),
    )
    .unwrap();
    (authorizer, token_file)
}

#[tokio::test]
async fn authorizes_an_authenticated_and_permitted_caller() {
    let server = MockServer::start().await;
    let dir = TempDir::new().unwrap();
    let (authorizer, _) = authorizer(&server, &dir).await;
    Mock::given(method("POST"))
        .and(path("/apis/authorization.k8s.io/v1/subjectaccessreviews"))
        .and(header("authorization", "Bearer service-token"))
        .and(body_partial_json(json!({
            "spec": {
                "user": "system:serviceaccount:cert-manager:cert-manager",
                "groups": ["system:serviceaccounts", "system:authenticated"],
                "uid": "user-uid",
                "resourceAttributes": {
                    "group": "acme.example.test",
                    "resource": "nordname",
                    "verb": "create"
                }
            }
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "status": {"allowed": true}
        })))
        .expect(1)
        .mount(&server)
        .await;

    let headers = forwarded_headers();
    let identity = authorizer
        .authorize(&caller(&headers, Some(FRONT_PROXY_CERT_DER)))
        .await
        .expect("authorized");
    assert_eq!(
        identity.username,
        "system:serviceaccount:cert-manager:cert-manager"
    );
    assert_eq!(identity.uid.as_deref(), Some("user-uid"));
    server.verify().await;
}

#[tokio::test]
async fn rejects_a_request_without_a_verified_client_certificate() {
    let server = MockServer::start().await;
    let dir = TempDir::new().unwrap();
    let (authorizer, _) = authorizer(&server, &dir).await;
    let headers = forwarded_headers();
    let error = authorizer
        .authorize(&caller(&headers, None))
        .await
        .expect_err("missing certificate");
    assert!(matches!(error, AuthError::Unauthenticated(_)));
}

#[tokio::test]
async fn rejects_a_client_certificate_outside_allowed_names() {
    let server = MockServer::start().await;
    let dir = TempDir::new().unwrap();
    let data = BTreeMap::from([
        (
            "requestheader-client-ca-file".to_owned(),
            "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n".to_owned(),
        ),
        (
            "requestheader-allowed-names".to_owned(),
            r#"["some-other-proxy"]"#.to_owned(),
        ),
    ]);
    let config = RequestHeaderConfig::from_extension_apiserver_authentication(&data)
        .unwrap()
        .0;
    let token_file = dir.path().join("token");
    std::fs::write(&token_file, "service-token\n").unwrap();
    let authorizer = KubernetesAuthorizer::new(
        Url::parse(&server.uri()).unwrap(),
        None,
        token_file,
        "acme.example.test".to_owned(),
        "nordname".to_owned(),
        config,
    )
    .unwrap();
    let headers = forwarded_headers();
    let error = authorizer
        .authorize(&caller(&headers, Some(FRONT_PROXY_CERT_DER)))
        .await
        .expect_err("disallowed proxy name");
    assert!(matches!(error, AuthError::Unauthenticated(_)));
}

#[tokio::test]
async fn rejects_missing_forwarded_user_headers() {
    let server = MockServer::start().await;
    let dir = TempDir::new().unwrap();
    let (authorizer, _) = authorizer(&server, &dir).await;
    let headers = HeaderMap::new();
    let error = authorizer
        .authorize(&caller(&headers, Some(FRONT_PROXY_CERT_DER)))
        .await
        .expect_err("missing user header");
    assert!(matches!(error, AuthError::Unauthenticated(_)));
}

#[tokio::test]
async fn rejects_an_authenticated_but_forbidden_caller() {
    let server = MockServer::start().await;
    let dir = TempDir::new().unwrap();
    let (authorizer, _) = authorizer(&server, &dir).await;
    Mock::given(method("POST"))
        .and(path("/apis/authorization.k8s.io/v1/subjectaccessreviews"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "status": {"allowed": false, "reason": "RBAC denied"}
        })))
        .expect(1)
        .mount(&server)
        .await;
    let headers = forwarded_headers();
    let error = authorizer
        .authorize(&caller(&headers, Some(FRONT_PROXY_CERT_DER)))
        .await
        .expect_err("forbidden");
    assert!(matches!(error, AuthError::Forbidden(reason) if reason.contains("RBAC denied")));
}

#[tokio::test]
async fn reports_subject_access_review_evaluation_errors() {
    let server = MockServer::start().await;
    let dir = TempDir::new().unwrap();
    let (authorizer, _) = authorizer(&server, &dir).await;
    Mock::given(method("POST"))
        .and(path("/apis/authorization.k8s.io/v1/subjectaccessreviews"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "status": {"allowed": false, "evaluationError": "authorizer exploded"}
        })))
        .mount(&server)
        .await;
    let headers = forwarded_headers();
    let error = authorizer
        .authorize(&caller(&headers, Some(FRONT_PROXY_CERT_DER)))
        .await
        .expect_err("evaluation error");
    assert!(
        matches!(error, AuthError::Unavailable(message) if message.contains("authorizer exploded"))
    );
}

#[tokio::test]
async fn reports_kubernetes_api_failures_as_unavailable() {
    let server = MockServer::start().await;
    let dir = TempDir::new().unwrap();
    let (authorizer, _) = authorizer(&server, &dir).await;
    Mock::given(method("POST"))
        .and(path("/apis/authorization.k8s.io/v1/subjectaccessreviews"))
        .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
        .mount(&server)
        .await;
    let headers = forwarded_headers();
    let error = authorizer
        .authorize(&caller(&headers, Some(FRONT_PROXY_CERT_DER)))
        .await
        .expect_err("unavailable");
    assert!(matches!(error, AuthError::Unavailable(_)));
}

#[tokio::test]
async fn reports_a_missing_service_account_token_as_unavailable() {
    let server = MockServer::start().await;
    let dir = TempDir::new().unwrap();
    let (authorizer, token_file) = authorizer(&server, &dir).await;
    std::fs::remove_file(token_file).unwrap();
    let headers = forwarded_headers();
    let error = authorizer
        .authorize(&caller(&headers, Some(FRONT_PROXY_CERT_DER)))
        .await
        .expect_err("unavailable");
    assert!(matches!(error, AuthError::Unavailable(_)));
}

#[tokio::test]
async fn loads_the_request_header_ca_from_the_extension_apiserver_configmap() {
    let server = MockServer::start().await;
    let dir = TempDir::new().unwrap();
    let token_file = dir.path().join("token");
    std::fs::write(&token_file, "service-token\n").unwrap();
    Mock::given(method("GET"))
        .and(path(
            "/api/v1/namespaces/kube-system/configmaps/extension-apiserver-authentication",
        ))
        .and(header("authorization", "Bearer service-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {
                "requestheader-client-ca-file": "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n",
                "requestheader-allowed-names": r#"["front-proxy-client"]"#,
                "requestheader-username-headers": r#"["X-Remote-User"]"#,
                "requestheader-group-headers": r#"["X-Remote-Group"]"#
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let (_, ca_pem) = KubernetesAuthorizer::from_cluster(
        Url::parse(&server.uri()).unwrap(),
        None,
        token_file,
        "acme.example.test".to_owned(),
        "nordname".to_owned(),
    )
    .await
    .expect("config loaded");
    assert!(
        String::from_utf8(ca_pem)
            .unwrap()
            .contains("BEGIN CERTIFICATE")
    );
    server.verify().await;
}
