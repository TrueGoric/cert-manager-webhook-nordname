mod support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use tower::ServiceExt;
use wiremock::matchers::any;
use wiremock::{Mock, MockServer};

use acme_solver::auth::{AuthError, Identity, RequestAuthorizer};
use acme_solver::provider::{DnsProvider, ProviderError, ProviderRegistry, TxtRecord};
use acme_solver::rate_limit::RateLimiter;
use acme_solver::solver::{ChallengeSolver, SolverPolicy};
use acme_solver::webhook::{AppState, build_router};
use support::ZoneMock;

const GROUP: &str = "acme.test";
const TEST_TOKEN: &str = "test-token";

#[derive(Debug, Clone, Copy, Default)]
struct TestAuthorizer;

#[async_trait]
impl RequestAuthorizer for TestAuthorizer {
    async fn authorize(&self, authorization: Option<&str>) -> Result<Identity, AuthError> {
        match authorization {
            Some(value) if value == format!("Bearer {TEST_TOKEN}") => Ok(Identity {
                username: "system:serviceaccount:cert-manager:cert-manager".to_owned(),
                groups: vec!["system:serviceaccounts".to_owned()],
                uid: None,
            }),
            Some(_) => Err(AuthError::Forbidden(
                "the caller cannot create the solver resource".to_owned(),
            )),
            None => Err(AuthError::Unauthenticated(
                "missing Authorization header".to_owned(),
            )),
        }
    }
}

#[derive(Default)]
struct FakeProvider {
    calls: Mutex<Vec<(String, TxtRecord)>>,
    failure: Option<ProviderError>,
}

impl FakeProvider {
    fn failing(error: ProviderError) -> Self {
        Self {
            failure: Some(error),
            ..Self::default()
        }
    }
}

#[async_trait]
impl DnsProvider for FakeProvider {
    fn name(&self) -> &str {
        "fake"
    }

    async fn present(&self, record: &TxtRecord) -> Result<(), ProviderError> {
        if let Some(error) = &self.failure {
            return Err(error.clone());
        }
        self.calls
            .lock()
            .unwrap()
            .push(("present".to_owned(), record.clone()));
        Ok(())
    }

    async fn cleanup(&self, record: &TxtRecord) -> Result<(), ProviderError> {
        if let Some(error) = &self.failure {
            return Err(error.clone());
        }
        self.calls
            .lock()
            .unwrap()
            .push(("cleanup".to_owned(), record.clone()));
        Ok(())
    }
}

fn router_with(provider: Arc<dyn DnsProvider>, solver_name: &str) -> Router {
    router_with_limits(provider, solver_name, 1_000, 8)
}

fn router_with_limits(
    provider: Arc<dyn DnsProvider>,
    solver_name: &str,
    rate_limit_per_minute: u32,
    max_concurrent: usize,
) -> Router {
    let mut registry = ProviderRegistry::new();
    registry
        .register_as(solver_name.to_owned(), provider)
        .unwrap();
    let solver = Arc::new(ChallengeSolver::new(
        registry,
        3_600,
        3_600,
        SolverPolicy {
            allowed_zones: vec!["example.com".to_owned()],
            require_acme_prefix: true,
            validate_acme_value: true,
        },
    ));
    build_router(AppState {
        group_name: GROUP.to_owned(),
        solver,
        authorizer: Arc::new(TestAuthorizer),
        rate_limiter: Arc::new(RateLimiter::new(rate_limit_per_minute)),
        semaphore: Arc::new(Semaphore::new(max_concurrent)),
        request_timeout: Duration::from_secs(5),
    })
}

fn payload(action: &str) -> Value {
    json!({
        "apiVersion": format!("{GROUP}/v1alpha1"),
        "kind": "ChallengePayload",
        "request": {
            "uid": "test-uid",
            "action": action,
            "type": "dns-01",
            "dnsName": "*.example.com",
            "key": "ADw2sEd82DUgXcQ9hNBZThJs7zVJkR5v9JeSbAb9mZY",
            "resourceNamespace": "cert-manager",
            "resolvedFQDN": "_acme-challenge.example.com.",
            "resolvedZone": "example.com.",
            "allowAmbientCredentials": false
        }
    })
}

async fn post_json(router: Router, uri: &str, body: &Value) -> (StatusCode, Value) {
    post_json_with_authorization(router, uri, body, Some(&format!("Bearer {TEST_TOKEN}"))).await
}

async fn post_json_with_authorization(
    router: Router,
    uri: &str,
    body: &Value,
    authorization: Option<&str>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(authorization) = authorization {
        builder = builder.header("authorization", authorization);
    }
    let request = builder
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap();
    let response = router.oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

async fn get(router: Router, uri: &str) -> (StatusCode, Vec<u8>) {
    let response = router
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, bytes.to_vec())
}

#[tokio::test]
async fn present_returns_a_success_payload_and_calls_the_provider() {
    let provider = Arc::new(FakeProvider::default());
    let router = router_with(provider.clone(), "fake");

    let (status, body) = post_json(
        router,
        &format!("/apis/{GROUP}/v1alpha1/fake"),
        &payload("Present"),
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["kind"], "ChallengePayload");
    assert_eq!(body["apiVersion"], format!("{GROUP}/v1alpha1"));
    assert_eq!(body["response"]["success"], true);
    assert_eq!(body["response"]["uid"], "test-uid");

    let calls = provider.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "present");
    assert_eq!(calls[0].1.name, "_acme-challenge");
}

#[tokio::test]
async fn cleanup_returns_a_success_payload() {
    let provider = Arc::new(FakeProvider::default());
    let router = router_with(provider.clone(), "fake");

    let (status, body) = post_json(
        router,
        &format!("/apis/{GROUP}/v1alpha1/fake"),
        &payload("CleanUp"),
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["response"]["success"], true);
    assert_eq!(provider.calls.lock().unwrap()[0].0, "cleanup");
}

#[tokio::test]
async fn provider_failure_is_reported_as_an_http_200_failed_payload() {
    let provider = Arc::new(FakeProvider::failing(ProviderError::Request(
        "upstream exploded".to_owned(),
    )));
    let router = router_with(provider, "fake");

    let (status, body) = post_json(
        router,
        &format!("/apis/{GROUP}/v1alpha1/fake"),
        &payload("Present"),
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["response"]["success"], false);
    assert_eq!(body["response"]["status"]["status"], "Failed");
    assert!(
        body["response"]["status"]["message"]
            .as_str()
            .unwrap()
            .contains("upstream exploded")
    );
}

#[tokio::test]
async fn invalid_challenge_requests_return_http_400() {
    let provider = Arc::new(FakeProvider::default());
    let router = router_with(provider, "fake");
    let mut body = payload("Present");
    body["request"]["resolvedZone"] = json!("");

    let (status, body) = post_json(router, &format!("/apis/{GROUP}/v1alpha1/fake"), &body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["kind"], "Status");
    assert!(body["message"].as_str().unwrap().contains("resolvedZone"));
}

#[tokio::test]
async fn unknown_solvers_return_http_404() {
    let provider = Arc::new(FakeProvider::default());
    let router = router_with(provider, "fake");
    let (status, body) = post_json(
        router,
        &format!("/apis/{GROUP}/v1alpha1/missing"),
        &payload("Present"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(
        body["message"]
            .as_str()
            .unwrap()
            .contains("unknown DNS solver")
    );
}

#[tokio::test]
async fn a_wrong_api_group_returns_http_404() {
    let provider = Arc::new(FakeProvider::default());
    let router = router_with(provider, "fake");
    let (status, _) = post_json(
        router,
        "/apis/other.test/v1alpha1/fake",
        &payload("Present"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn malformed_json_returns_http_400() {
    let provider = Arc::new(FakeProvider::default());
    let router = router_with(provider, "fake");
    let request = Request::builder()
        .method("POST")
        .uri(format!("/apis/{GROUP}/v1alpha1/fake"))
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {TEST_TOKEN}"))
        .body(Body::from("{not json"))
        .unwrap();
    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_payload_without_a_request_returns_http_400() {
    let provider = Arc::new(FakeProvider::default());
    let router = router_with(provider, "fake");
    let (status, body) = post_json(
        router,
        &format!("/apis/{GROUP}/v1alpha1/fake"),
        &json!({"kind": "ChallengePayload"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body["message"]
            .as_str()
            .unwrap()
            .contains("does not contain a request")
    );
}

#[tokio::test]
async fn exposes_health_readiness_and_discovery() {
    let provider = Arc::new(FakeProvider::default());
    let router = router_with(provider, "fake");

    let (status, body) = get(router.clone(), "/healthz").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"ok");

    let (status, body) = get(router.clone(), "/readyz").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"ok");

    let (status, body) = get(router.clone(), &format!("/apis/{GROUP}")).await;
    assert_eq!(status, StatusCode::OK);
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["kind"], "APIGroup");
    assert_eq!(body["name"], GROUP);

    let (status, body) = get(router, &format!("/apis/{GROUP}/v1alpha1")).await;
    assert_eq!(status, StatusCode::OK);
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["kind"], "APIResourceList");
    assert_eq!(body["resources"][0]["name"], "fake");
    assert_eq!(body["resources"][0]["kind"], "ChallengePayload");
}

#[tokio::test]
async fn sets_defensive_response_headers() {
    let provider = Arc::new(FakeProvider::default());
    let router = router_with(provider, "fake");
    let response = router
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    assert_eq!(
        response.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
}

#[tokio::test]
async fn unauthenticated_direct_requests_are_rejected() {
    let provider = Arc::new(FakeProvider::default());
    let router = router_with(provider, "fake");
    let (status, body) = post_json_with_authorization(
        router,
        &format!("/apis/{GROUP}/v1alpha1/fake"),
        &payload("Present"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["kind"], "Status");
}

#[tokio::test]
async fn unauthorized_callers_are_forbidden() {
    let provider = Arc::new(FakeProvider::default());
    let router = router_with(provider, "fake");
    let (status, _) = post_json_with_authorization(
        router,
        &format!("/apis/{GROUP}/v1alpha1/fake"),
        &payload("Present"),
        Some("Bearer different-token"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn zones_outside_the_allowlist_are_forbidden() {
    let provider = Arc::new(FakeProvider::default());
    let router = router_with(provider, "fake");
    let mut body = payload("Present");
    body["request"]["resolvedFQDN"] = json!("_acme-challenge.other.com.");
    body["request"]["resolvedZone"] = json!("other.com.");
    let (status, body) = post_json(router, &format!("/apis/{GROUP}/v1alpha1/fake"), &body).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body["message"].as_str().unwrap().contains("not allowed"));
}

#[tokio::test]
async fn non_acme_record_names_are_forbidden() {
    let provider = Arc::new(FakeProvider::default());
    let router = router_with(provider, "fake");
    let mut body = payload("Present");
    body["request"]["resolvedFQDN"] = json!("_dmarc.example.com.");
    let (status, body) = post_json(router, &format!("/apis/{GROUP}/v1alpha1/fake"), &body).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        body["message"]
            .as_str()
            .unwrap()
            .contains("not an ACME challenge")
    );
}

#[tokio::test]
async fn invalid_acme_values_are_rejected() {
    let provider = Arc::new(FakeProvider::default());
    let router = router_with(provider, "fake");
    let mut body = payload("Present");
    body["request"]["key"] = json!("not-a-valid-digest");
    let (status, body) = post_json(router, &format!("/apis/{GROUP}/v1alpha1/fake"), &body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["message"].as_str().unwrap().contains("ACME"));
}

#[tokio::test]
async fn excessive_ttl_is_rejected() {
    let provider = Arc::new(FakeProvider::default());
    let router = router_with(provider, "fake");
    let mut body = payload("Present");
    body["request"]["config"] = json!({"ttl": 604800});
    let (status, _) = post_json(router, &format!("/apis/{GROUP}/v1alpha1/fake"), &body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn rate_limited_requests_are_rejected() {
    let provider = Arc::new(FakeProvider::default());
    let router = router_with_limits(provider, "fake", 1, 8);
    let uri = format!("/apis/{GROUP}/v1alpha1/fake");
    let (status, _) = post_json(router.clone(), &uri, &payload("Present")).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post_json(router, &uri, &payload("Present")).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn end_to_end_present_and_cleanup_against_a_nordname_api_double() {
    let server = MockServer::start().await;
    let state = support::ZoneState::default();
    Mock::given(any())
        .respond_with(ZoneMock(state.clone()))
        .mount(&server)
        .await;

    let provider = Arc::new(support::provider(&server, 3));
    let router = router_with(provider, "nordname");
    let uri = format!("/apis/{GROUP}/v1alpha1/nordname");

    let (status, body) = post_json(router.clone(), &uri, &payload("Present")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["response"]["success"], true);
    assert_eq!(state.adds(), 1);
    assert_eq!(state.records().len(), 1);

    let (status, body) = post_json(router, &uri, &payload("CleanUp")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["response"]["success"], true);
    assert_eq!(state.deletes(), vec!["rec-1".to_owned()]);
    assert!(state.records().is_empty());
}
