use std::path::PathBuf;

use serde_json::json;
use tempfile::TempDir;
use url::Url;
use wiremock::matchers::{body_partial_json, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use acme_solver::auth::{AuthError, KubernetesAuthorizer, RequestAuthorizer};

async fn authorizer(server: &MockServer, dir: &TempDir) -> (KubernetesAuthorizer, PathBuf) {
    let token_file = dir.path().join("token");
    std::fs::write(&token_file, "service-token\n").unwrap();
    let authorizer = KubernetesAuthorizer::new(
        Url::parse(&server.uri()).unwrap(),
        None,
        token_file.clone(),
        "acme.example.test".to_owned(),
        "nordname".to_owned(),
    )
    .unwrap();
    (authorizer, token_file)
}

async fn mount_token_review(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/apis/authentication.k8s.io/v1/tokenreviews"))
        .and(header("authorization", "Bearer service-token"))
        .and(body_partial_json(json!({
            "spec": {"token": "caller-token"}
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "status": {
                "authenticated": true,
                "user": {
                    "username": "system:serviceaccount:cert-manager:cert-manager",
                    "groups": ["system:serviceaccounts"],
                    "uid": "user-uid"
                }
            }
        })))
        .expect(1)
        .mount(server)
        .await;
}

#[tokio::test]
async fn authorizes_an_authenticated_and_permitted_caller() {
    let server = MockServer::start().await;
    let dir = TempDir::new().unwrap();
    let (authorizer, _) = authorizer(&server, &dir).await;
    mount_token_review(&server).await;
    Mock::given(method("POST"))
        .and(path("/apis/authorization.k8s.io/v1/subjectaccessreviews"))
        .and(header("authorization", "Bearer service-token"))
        .and(body_partial_json(json!({
            "spec": {
                "user": "system:serviceaccount:cert-manager:cert-manager",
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

    let identity = authorizer
        .authorize(Some("Bearer caller-token"))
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
async fn rejects_a_missing_token_without_calling_kubernetes() {
    let server = MockServer::start().await;
    let dir = TempDir::new().unwrap();
    let (authorizer, _) = authorizer(&server, &dir).await;
    let error = authorizer.authorize(None).await.expect_err("missing token");
    assert!(matches!(error, AuthError::Unauthenticated(_)));
}

#[tokio::test]
async fn rejects_an_unauthenticated_token() {
    let server = MockServer::start().await;
    let dir = TempDir::new().unwrap();
    let (authorizer, _) = authorizer(&server, &dir).await;
    Mock::given(method("POST"))
        .and(path("/apis/authentication.k8s.io/v1/tokenreviews"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "status": {"authenticated": false, "error": "token expired"}
        })))
        .expect(1)
        .mount(&server)
        .await;

    let error = authorizer
        .authorize(Some("Bearer caller-token"))
        .await
        .expect_err("unauthenticated");
    assert!(matches!(error, AuthError::Unauthenticated(message) if message.contains("expired")));
}

#[tokio::test]
async fn rejects_an_authenticated_but_forbidden_caller() {
    let server = MockServer::start().await;
    let dir = TempDir::new().unwrap();
    let (authorizer, _) = authorizer(&server, &dir).await;
    mount_token_review(&server).await;
    Mock::given(method("POST"))
        .and(path("/apis/authorization.k8s.io/v1/subjectaccessreviews"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "status": {"allowed": false, "reason": "RBAC denied"}
        })))
        .expect(1)
        .mount(&server)
        .await;

    let error = authorizer
        .authorize(Some("Bearer caller-token"))
        .await
        .expect_err("forbidden");
    assert!(matches!(error, AuthError::Forbidden(reason) if reason.contains("RBAC denied")));
}

#[tokio::test]
async fn reports_subject_access_review_evaluation_errors() {
    let server = MockServer::start().await;
    let dir = TempDir::new().unwrap();
    let (authorizer, _) = authorizer(&server, &dir).await;
    mount_token_review(&server).await;
    Mock::given(method("POST"))
        .and(path("/apis/authorization.k8s.io/v1/subjectaccessreviews"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "status": {"allowed": false, "evaluationError": "authorizer exploded"}
        })))
        .expect(1)
        .mount(&server)
        .await;

    let error = authorizer
        .authorize(Some("Bearer caller-token"))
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
        .and(path("/apis/authentication.k8s.io/v1/tokenreviews"))
        .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
        .mount(&server)
        .await;

    let error = authorizer
        .authorize(Some("Bearer caller-token"))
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
    let error = authorizer
        .authorize(Some("Bearer caller-token"))
        .await
        .expect_err("unavailable");
    assert!(matches!(error, AuthError::Unavailable(_)));
}
