mod support;

use std::sync::Arc;

use serde_json::json;
use wiremock::matchers::{any, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use acme_solver::provider::nordname::NordNameProvider;
use acme_solver::provider::{DnsProvider, ProviderError, TxtRecord};
use support::ZoneMock;

fn record(value: &str) -> TxtRecord {
    TxtRecord::new("_acme-challenge.example.com.", "example.com.", value, 300).expect("record")
}

#[tokio::test]
async fn present_creates_a_missing_record() {
    let server = MockServer::start().await;
    let state = support::ZoneState::default();
    Mock::given(any())
        .respond_with(ZoneMock(state.clone()))
        .mount(&server)
        .await;

    support::provider(&server, 1)
        .present(&record("value-1"))
        .await
        .expect("present");

    assert_eq!(state.adds(), 1);
    let records = state.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["name"], "_acme-challenge");
    assert_eq!(records[0]["type"], "TXT");
    assert_eq!(records[0]["ttl"], 300);
    assert_eq!(records[0]["content"], "value-1");
    assert!(
        state
            .auth_headers()
            .iter()
            .all(|header| header == "token not-a-real-key")
    );
}

#[tokio::test]
async fn present_is_idempotent_when_the_record_exists() {
    let server = MockServer::start().await;
    let state = support::ZoneState::default();
    state.push_record("existing", "_acme-challenge", "TXT", "same-value");
    Mock::given(any())
        .respond_with(ZoneMock(state.clone()))
        .mount(&server)
        .await;

    support::provider(&server, 1)
        .present(&record("same-value"))
        .await
        .expect("present");

    assert_eq!(state.adds(), 0);
}

#[tokio::test]
async fn present_adds_a_second_value_for_the_same_name() {
    let server = MockServer::start().await;
    let state = support::ZoneState::default();
    state.push_record("first", "_acme-challenge", "TXT", "first-value");
    Mock::given(any())
        .respond_with(ZoneMock(state.clone()))
        .mount(&server)
        .await;

    support::provider(&server, 1)
        .present(&record("second-value"))
        .await
        .expect("present");

    assert_eq!(state.adds(), 1);
    assert_eq!(state.records().len(), 2);
}

#[tokio::test]
async fn cleanup_deletes_only_the_matching_txt_record() {
    let server = MockServer::start().await;
    let state = support::ZoneState::default();
    state.push_record("wanted", "_acme-challenge", "TXT", "wanted-value");
    state.push_record("other", "_acme-challenge", "TXT", "other-value");
    state.push_record("cname", "_acme-challenge", "CNAME", "wanted-value");
    Mock::given(any())
        .respond_with(ZoneMock(state.clone()))
        .mount(&server)
        .await;

    support::provider(&server, 1)
        .cleanup(&record("wanted-value"))
        .await
        .expect("cleanup");

    assert_eq!(state.deletes(), vec!["wanted".to_owned()]);
    let remaining = state.records();
    assert_eq!(remaining.len(), 2);
    assert!(remaining.iter().any(|record| record["id"] == "other"));
    assert!(remaining.iter().any(|record| record["id"] == "cname"));
}

#[tokio::test]
async fn cleanup_deletes_all_duplicate_values_for_the_same_name() {
    let server = MockServer::start().await;
    let state = support::ZoneState::default();
    state.push_record("first", "_acme-challenge", "TXT", "same-value");
    state.push_record("second", "_acme-challenge", "TXT", "same-value");
    state.push_record("other", "_acme-challenge", "TXT", "other-value");
    Mock::given(any())
        .respond_with(ZoneMock(state.clone()))
        .mount(&server)
        .await;

    support::provider(&server, 1)
        .cleanup(&record("same-value"))
        .await
        .expect("cleanup");

    let mut deleted = state.deletes();
    deleted.sort();
    assert_eq!(deleted, vec!["first".to_owned(), "second".to_owned()]);
    assert_eq!(state.records().len(), 1);
    assert_eq!(state.records()[0]["id"], "other");
}

#[tokio::test]
async fn cleanup_is_idempotent_when_the_record_is_missing() {
    let server = MockServer::start().await;
    let state = support::ZoneState::default();
    Mock::given(any())
        .respond_with(ZoneMock(state.clone()))
        .mount(&server)
        .await;

    support::provider(&server, 1)
        .cleanup(&record("missing"))
        .await
        .expect("cleanup");
    assert!(state.deletes().is_empty());
}

#[tokio::test]
async fn cleanup_treats_a_missing_zone_as_already_gone() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v3/domain/example.com/get_dns_zone"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "status": 404,
            "detail": "Zone for this domain not found"
        })))
        .expect(1)
        .mount(&server)
        .await;

    support::provider(&server, 1)
        .cleanup(&record("value"))
        .await
        .expect("cleanup is idempotent");
    server.verify().await;
}

#[tokio::test]
async fn cleanup_treats_a_missing_record_as_already_gone() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v3/domain/example.com/get_dns_zone"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {
                "id": "gone",
                "name": "_acme-challenge",
                "type": "TXT",
                "ttl": 300,
                "content": "value"
            }
        ])))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/api/v3/domain/example.com/delete_dns_record"))
        .and(wiremock::matchers::query_param("id", "gone"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "status": 404,
            "detail": "record not found"
        })))
        .expect(1)
        .mount(&server)
        .await;

    support::provider(&server, 1)
        .cleanup(&record("value"))
        .await
        .expect("cleanup is idempotent");
    server.verify().await;
}

#[tokio::test]
async fn maps_authentication_failures_to_the_credentials_variant() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v3/domain/example.com/get_dns_zone"))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "status": 401,
            "detail": "invalid authorization token"
        })))
        .mount(&server)
        .await;

    let error = support::provider(&server, 1)
        .present(&record("value"))
        .await
        .expect_err("authentication failure");
    assert!(matches!(error, ProviderError::Credentials(_)));
}

#[tokio::test]
async fn concurrent_present_calls_do_not_create_duplicates() {
    let server = MockServer::start().await;
    let state = support::ZoneState::default();
    Mock::given(any())
        .respond_with(ZoneMock(state.clone()))
        .mount(&server)
        .await;

    let provider = Arc::new(support::provider(&server, 1));
    let first = record("same-value");
    let second = first.clone();
    let (a, b) = tokio::join!(provider.present(&first), provider.present(&second));
    a.expect("first present");
    b.expect("second present");

    assert_eq!(state.adds(), 1);
    assert_eq!(state.records().len(), 1);
}

#[tokio::test]
async fn does_not_retry_a_transient_add_failure() {
    let server = MockServer::start().await;
    let state = support::ZoneState::default();
    state
        .fail_next_adds
        .store(1, std::sync::atomic::Ordering::SeqCst);
    Mock::given(any())
        .respond_with(ZoneMock(state.clone()))
        .mount(&server)
        .await;

    let error = support::provider(&server, 3)
        .present(&record("value"))
        .await
        .expect_err("POST is not retried");
    assert!(matches!(error, ProviderError::Request(_)));
    assert_eq!(state.adds(), 1);
    assert!(state.records().is_empty());
}

#[test]
fn provider_name_is_nordname() {
    let config = acme_solver::provider::nordname::NordNameConfig::new(
        "key",
        url::Url::parse("https://api.nordname.fi/api/v3").unwrap(),
    );
    let provider = NordNameProvider::new(config).unwrap();
    assert_eq!(provider.name(), "nordname");
}
