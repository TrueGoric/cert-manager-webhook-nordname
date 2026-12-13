#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use url::Url;
use wiremock::{Request, Respond, ResponseTemplate};

use acme_solver::provider::nordname::{NordNameConfig, NordNameProvider};

pub const TEST_API_KEY: &str = "not-a-real-key";

#[derive(Clone, Default)]
pub struct ZoneState {
    pub records: Arc<Mutex<Vec<Value>>>,
    /// Number of add_dns_record requests seen.
    pub adds: Arc<AtomicUsize>,
    /// IDs passed to delete_dns_record, in order.
    pub deletes: Arc<Mutex<Vec<String>>>,
    /// Authorization headers seen on every request.
    pub auth_headers: Arc<Mutex<Vec<String>>>,
    /// Return 503 for this many add_dns_record calls before succeeding.
    pub fail_next_adds: Arc<AtomicUsize>,
    /// Return 503 for this many get_dns_zone calls before succeeding.
    pub fail_next_gets: Arc<AtomicUsize>,
    pub next_id: Arc<AtomicUsize>,
}

impl ZoneState {
    pub fn records(&self) -> Vec<Value> {
        self.records.lock().unwrap().clone()
    }

    pub fn adds(&self) -> usize {
        self.adds.load(Ordering::SeqCst)
    }

    pub fn deletes(&self) -> Vec<String> {
        self.deletes.lock().unwrap().clone()
    }

    pub fn auth_headers(&self) -> Vec<String> {
        self.auth_headers.lock().unwrap().clone()
    }

    pub fn push_record(&self, id: &str, name: &str, record_type: &str, content: &str) {
        self.records.lock().unwrap().push(json!({
            "id": id,
            "name": name,
            "type": record_type,
            "ttl": 3600,
            "content": content,
        }));
    }
}

/// A small stateful NordName API double. It implements the three endpoints the
/// solver uses, records requests, and can inject transient failures.
#[derive(Clone)]
pub struct ZoneMock(pub ZoneState);

impl Respond for ZoneMock {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        self.0.auth_headers.lock().unwrap().push(
            request
                .headers
                .get("authorization")
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_owned(),
        );

        let path = request.url.path();
        let params: HashMap<String, String> = request
            .url
            .query_pairs()
            .map(|(key, value)| (key.into_owned(), value.into_owned()))
            .collect();

        if path.ends_with("/get_dns_zone") {
            if self.0.fail_next_gets.load(Ordering::SeqCst) > 0 {
                self.0.fail_next_gets.fetch_sub(1, Ordering::SeqCst);
                return ResponseTemplate::new(503)
                    .set_body_json(json!({"status": 503, "detail": "try again"}));
            }
            return ResponseTemplate::new(200).set_body_json(self.0.records());
        }

        if path.ends_with("/add_dns_record") {
            self.0.adds.fetch_add(1, Ordering::SeqCst);
            if self.0.fail_next_adds.load(Ordering::SeqCst) > 0 {
                self.0.fail_next_adds.fetch_sub(1, Ordering::SeqCst);
                return ResponseTemplate::new(503)
                    .set_body_json(json!({"status": 503, "detail": "try again"}));
            }
            let id = format!("rec-{}", self.0.next_id.fetch_add(1, Ordering::SeqCst) + 1);
            let record = json!({
                "id": id,
                "name": params.get("name").cloned().unwrap_or_default(),
                "type": params.get("type").cloned().unwrap_or_default(),
                "ttl": params
                    .get("ttl")
                    .and_then(|value| value.parse::<u64>().ok())
                    .unwrap_or(0),
                "content": params.get("content").cloned().unwrap_or_default(),
            });
            self.0.records.lock().unwrap().push(record.clone());
            return ResponseTemplate::new(200).set_body_json(record);
        }

        if path.ends_with("/delete_dns_record") {
            let id = params.get("id").cloned().unwrap_or_default();
            self.0.deletes.lock().unwrap().push(id.clone());
            self.0
                .records
                .lock()
                .unwrap()
                .retain(|record| record["id"].as_str() != Some(id.as_str()));
            return ResponseTemplate::new(200)
                .set_body_json(json!({"status": 200, "detail": "Success"}));
        }

        ResponseTemplate::new(404)
            .set_body_json(json!({"status": 404, "detail": "Zone for this domain not found"}))
    }
}

pub fn provider(server: &wiremock::MockServer, max_attempts: u32) -> NordNameProvider {
    let base_url = Url::parse(&format!("{}/api/v3", server.uri())).unwrap();
    let mut config = NordNameConfig::new(TEST_API_KEY, base_url);
    config.max_attempts = max_attempts;
    config.retry_base = Duration::from_millis(1);
    config.timeout = Duration::from_secs(5);
    NordNameProvider::new(config).expect("provider")
}
