mod support;

use std::time::Duration;

use serde_json::json;
use url::Url;
use wiremock::matchers::{any, header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

use acme_solver::provider::nordname::{NordNameClient, NordNameError};
use support::ZoneMock;

fn client(server: &MockServer, max_attempts: u32) -> NordNameClient {
    client_with_limits(server, max_attempts, 4 * 1024 * 1024)
}

fn client_with_limits(
    server: &MockServer,
    max_attempts: u32,
    max_response_bytes: usize,
) -> NordNameClient {
    NordNameClient::new(
        Url::parse(&format!("{}/api/v3", server.uri())).unwrap(),
        support::TEST_API_KEY,
        Some("customer-uuid".to_owned()),
        Duration::from_secs(5),
        max_attempts,
        Duration::from_millis(1),
        max_response_bytes,
        10_000,
    )
    .unwrap()
}

#[tokio::test]
async fn get_zone_sends_the_nordname_authorisation_scheme() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v3/domain/example.com/get_dns_zone"))
        .and(header("authorization", "token not-a-real-key"))
        .and(header("x-customer-uuid", "customer-uuid"))
        .and(header("accept", "application/json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {
                "id": "abcde12345",
                "name": "_acme-challenge",
                "type": "TXT",
                "ttl": 3600,
                "content": "value",
                "locked": 0,
                "is_dynamic": 0
            }
        ])))
        .expect(1)
        .mount(&server)
        .await;

    let records = client(&server, 1)
        .get_zone("example.com")
        .await
        .expect("zone");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].id, "abcde12345");
    assert_eq!(records[0].content, "value");
    server.verify().await;
}

#[tokio::test]
async fn add_txt_record_uses_query_parameters() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v3/domain/example.com/add_dns_record"))
        .and(query_param("name", "_acme-challenge"))
        .and(query_param("type", "TXT"))
        .and(query_param("ttl", "300"))
        .and(query_param(
            "content",
            "ADw2sEd82DUgXcQ9hNBZThJs7zVJkR5v9JeSbAb9mZY",
        ))
        .and(header("authorization", "token not-a-real-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "abcde12345",
            "name": "_acme-challenge",
            "type": "TXT",
            "ttl": 300,
            "content": "ADw2sEd82DUgXcQ9hNBZThJs7zVJkR5v9JeSbAb9mZY"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let created = client(&server, 1)
        .add_txt_record(
            "example.com",
            "_acme-challenge",
            "ADw2sEd82DUgXcQ9hNBZThJs7zVJkR5v9JeSbAb9mZY",
            300,
        )
        .await
        .expect("create");
    assert_eq!(created.id, "abcde12345");
    server.verify().await;
}

#[tokio::test]
async fn delete_record_sends_the_record_id() {
    let server = MockServer::start().await;
    Mock::given(method("DELETE"))
        .and(path("/api/v3/domain/example.com/delete_dns_record"))
        .and(query_param("id", "abcde12345"))
        .and(header("authorization", "token not-a-real-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": 200,
            "detail": "Success"
        })))
        .expect(1)
        .mount(&server)
        .await;

    client(&server, 1)
        .delete_record("example.com", "abcde12345")
        .await
        .expect("delete");
    server.verify().await;
}

#[tokio::test]
async fn surfaces_the_api_error_detail() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v3/domain/example.com/get_dns_zone"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "status": 400,
            "detail": "Invalid domain or hostname",
            "error_code": "no_customer"
        })))
        .mount(&server)
        .await;

    let error = client(&server, 1)
        .get_zone("example.com")
        .await
        .expect_err("api error");
    match error {
        NordNameError::Http { status, detail } => {
            assert_eq!(status, 400);
            assert!(detail.contains("Invalid domain or hostname"));
            assert!(detail.contains("no_customer"));
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[tokio::test]
async fn retries_transient_get_errors() {
    let server = MockServer::start().await;
    let state = support::ZoneState::default();
    state
        .fail_next_gets
        .store(1, std::sync::atomic::Ordering::SeqCst);
    Mock::given(any())
        .respond_with(ZoneMock(state.clone()))
        .mount(&server)
        .await;

    let records = client(&server, 3)
        .get_zone("example.com")
        .await
        .expect("eventually succeeds");
    assert!(records.is_empty());
}

#[tokio::test]
async fn does_not_retry_add_requests() {
    let server = MockServer::start().await;
    let state = support::ZoneState::default();
    state
        .fail_next_adds
        .store(1, std::sync::atomic::Ordering::SeqCst);
    Mock::given(any())
        .respond_with(ZoneMock(state.clone()))
        .mount(&server)
        .await;

    let error = client(&server, 3)
        .add_txt_record("example.com", "_acme-challenge", "value", 3600)
        .await
        .expect_err("POST is not retried");
    assert!(matches!(error, NordNameError::Http { status: 503, .. }));
    assert_eq!(state.adds(), 1);
}

#[tokio::test]
async fn does_not_retry_client_errors() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v3/domain/example.com/get_dns_zone"))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "status": 401,
            "detail": "invalid authorization token"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let error = client(&server, 5)
        .get_zone("example.com")
        .await
        .expect_err("not retried");
    assert!(matches!(error, NordNameError::Http { status: 401, .. }));
    server.verify().await;
}

#[tokio::test]
async fn redacts_the_api_key_from_upstream_errors() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v3/domain/example.com/get_dns_zone"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "status": 400,
            "detail": format!("bad token {} and a very long message", support::TEST_API_KEY)
        })))
        .mount(&server)
        .await;

    let error = client(&server, 1)
        .get_zone("example.com")
        .await
        .expect_err("api error");
    let message = error.to_string();
    assert!(!message.contains(support::TEST_API_KEY));
    assert!(message.contains("[REDACTED]"));
    assert!(message.len() < 600);
}

#[tokio::test]
async fn rejects_oversized_responses() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v3/domain/example.com/get_dns_zone"))
        .respond_with(ResponseTemplate::new(200).set_body_string("x".repeat(1024)))
        .mount(&server)
        .await;

    let error = client_with_limits(&server, 1, 10)
        .get_zone("example.com")
        .await
        .expect_err("oversized response");
    assert!(matches!(error, NordNameError::Decode(message) if message.contains("larger")));
}
