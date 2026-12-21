use thiserror::Error;

use crate::logging::sanitize_log_value;
use crate::provider::{ProviderError, ProviderRegistry, RecordError, TxtRecord};
use crate::webhook::protocol::{ChallengeAction, ChallengeRequest, SolverConfig};

pub const MIN_TTL: u32 = crate::config::MIN_TTL;

/// Server-side DNS scope policy. This is enforced independently of cert-manager
/// Issuer selectors so a caller that can create its own Issuer cannot widen the
/// zones the solver is willing to modify.
#[derive(Debug, Clone)]
pub struct SolverPolicy {
    pub allowed_zones: Vec<String>,
    pub require_acme_prefix: bool,
    pub validate_acme_value: bool,
}

impl Default for SolverPolicy {
    fn default() -> Self {
        Self {
            allowed_zones: Vec::new(),
            require_acme_prefix: true,
            validate_acme_value: true,
        }
    }
}

/// Provider-independent challenge handling.
#[derive(Debug, Clone)]
pub struct ChallengeSolver {
    providers: ProviderRegistry,
    default_ttl: u32,
    max_ttl: u32,
    policy: SolverPolicy,
}

impl ChallengeSolver {
    pub fn new(
        providers: ProviderRegistry,
        default_ttl: u32,
        max_ttl: u32,
        policy: SolverPolicy,
    ) -> Self {
        Self {
            providers,
            default_ttl,
            max_ttl,
            policy,
        }
    }

    pub fn providers(&self) -> &ProviderRegistry {
        &self.providers
    }

    pub async fn solve(
        &self,
        solver_name: &str,
        request: &ChallengeRequest,
    ) -> Result<(), SolverError> {
        let provider =
            self.providers
                .get(solver_name)
                .ok_or_else(|| SolverError::UnknownSolver {
                    solver: solver_name.to_owned(),
                    registered: self.providers.names().join(", "),
                })?;

        if !request.challenge_type.eq_ignore_ascii_case("dns-01") {
            return Err(SolverError::InvalidRequest(format!(
                "unsupported challenge type {:?}; this webhook only solves dns-01",
                request.challenge_type
            )));
        }

        let config: SolverConfig = match &request.config {
            Some(value) => serde_json::from_value(value.clone()).map_err(|error| {
                SolverError::InvalidRequest(format!("invalid solver config: {error}"))
            })?,
            None => SolverConfig::default(),
        };

        let ttl = config.ttl.unwrap_or(self.default_ttl);
        if !(MIN_TTL..=self.max_ttl).contains(&ttl) {
            return Err(SolverError::InvalidRequest(format!(
                "TTL {ttl} is outside the supported range {MIN_TTL}..={}",
                self.max_ttl
            )));
        }

        let record = TxtRecord::new(
            &request.resolved_fqdn,
            &request.resolved_zone,
            &request.key,
            ttl,
        )
        .map_err(SolverError::from_record_error)?;

        self.enforce_policy(&record)?;

        tracing::info!(
            uid = %sanitize_log_value(&request.uid, 128),
            action = request.action.as_str(),
            solver = %sanitize_log_value(solver_name, 128),
            dns_name = %sanitize_log_value(&request.dns_name, 256),
            fqdn = %record.absolute_name(),
            zone = %record.zone,
            ttl = record.ttl,
            namespace = %sanitize_log_value(&request.resource_namespace, 128),
            "handling ACME DNS-01 challenge"
        );

        match request.action {
            ChallengeAction::Present => provider
                .present(&record)
                .await
                .map_err(SolverError::Provider),
            ChallengeAction::CleanUp => provider
                .cleanup(&record)
                .await
                .map_err(SolverError::Provider),
        }
    }

    fn enforce_policy(&self, record: &TxtRecord) -> Result<(), SolverError> {
        if self.policy.allowed_zones.is_empty() {
            return Err(SolverError::Forbidden(
                "no allowed DNS zones are configured; set NORDNAME_ALLOWED_ZONES".to_owned(),
            ));
        }
        if !self
            .policy
            .allowed_zones
            .iter()
            .any(|zone| record_fqdn_is_within_zone(&record.fqdn, zone))
        {
            return Err(SolverError::Forbidden(format!(
                "DNS zone {:?} for record {:?} is not allowed by NORDNAME_ALLOWED_ZONES",
                record.zone, record.fqdn
            )));
        }
        if self.policy.require_acme_prefix
            && record.name != "_acme-challenge"
            && !record.name.starts_with("_acme-challenge.")
        {
            return Err(SolverError::Forbidden(format!(
                "record name {:?} is not an ACME challenge name",
                record.name
            )));
        }
        if self.policy.validate_acme_value && !is_valid_acme_value(&record.value) {
            return Err(SolverError::InvalidRequest(
                "the TXT value is not a valid ACME DNS-01 digest".to_owned(),
            ));
        }
        Ok(())
    }
}

fn record_fqdn_is_within_zone(fqdn: &str, allowed_zone: &str) -> bool {
    fqdn == allowed_zone
        || fqdn
            .strip_suffix(allowed_zone)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn is_valid_acme_value(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[derive(Debug, Error)]
pub enum SolverError {
    #[error("unknown DNS solver {solver:?}; registered solvers: {registered}")]
    UnknownSolver { solver: String, registered: String },
    #[error("invalid challenge request: {0}")]
    InvalidRequest(String),
    #[error("challenge forbidden: {0}")]
    Forbidden(String),
    #[error("{0}")]
    Provider(ProviderError),
}

impl SolverError {
    fn from_record_error(error: RecordError) -> Self {
        Self::InvalidRequest(error.to_string())
    }

    pub fn is_invalid_request(&self) -> bool {
        matches!(self, Self::InvalidRequest(_))
    }

    pub fn is_forbidden(&self) -> bool {
        matches!(self, Self::Forbidden(_))
    }

    pub fn is_unknown_solver(&self) -> bool {
        matches!(self, Self::UnknownSolver { .. })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;

    use super::*;
    use crate::webhook::protocol::SolverConfig;

    #[derive(Default)]
    struct FakeProvider {
        present: Mutex<Vec<TxtRecord>>,
        cleanup: Mutex<Vec<TxtRecord>>,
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
    impl crate::provider::DnsProvider for FakeProvider {
        fn name(&self) -> &str {
            "fake"
        }

        async fn present(&self, record: &TxtRecord) -> Result<(), ProviderError> {
            if let Some(error) = &self.failure {
                return Err(error.clone());
            }
            self.present.lock().unwrap().push(record.clone());
            Ok(())
        }

        async fn cleanup(&self, record: &TxtRecord) -> Result<(), ProviderError> {
            if let Some(error) = &self.failure {
                return Err(error.clone());
            }
            self.cleanup.lock().unwrap().push(record.clone());
            Ok(())
        }
    }

    fn solver_with(provider: Arc<FakeProvider>) -> ChallengeSolver {
        let mut registry = ProviderRegistry::new();
        registry.register(provider).unwrap();
        ChallengeSolver::new(
            registry,
            3_600,
            3_600,
            SolverPolicy {
                allowed_zones: vec!["example.com".to_owned()],
                require_acme_prefix: true,
                validate_acme_value: true,
            },
        )
    }

    fn request(action: ChallengeAction) -> ChallengeRequest {
        ChallengeRequest {
            uid: "uid".to_owned(),
            action,
            challenge_type: "dns-01".to_owned(),
            dns_name: "*.example.com".to_owned(),
            key: "ADw2sEd82DUgXcQ9hNBZThJs7zVJkR5v9JeSbAb9mZY".to_owned(),
            resource_namespace: "cert-manager".to_owned(),
            resolved_fqdn: "_acme-challenge.example.com.".to_owned(),
            resolved_zone: "example.com.".to_owned(),
            allow_ambient_credentials: false,
            config: None,
        }
    }

    #[tokio::test]
    async fn presents_and_cleans_up_through_the_selected_provider() {
        let provider = Arc::new(FakeProvider::default());
        let solver = solver_with(provider.clone());

        solver
            .solve("fake", &request(ChallengeAction::Present))
            .await
            .unwrap();
        solver
            .solve("fake", &request(ChallengeAction::CleanUp))
            .await
            .unwrap();

        let presented = provider.present.lock().unwrap();
        assert_eq!(presented.len(), 1);
        assert_eq!(presented[0].zone, "example.com");
        assert_eq!(presented[0].name, "_acme-challenge");
        assert_eq!(presented[0].ttl, 3_600);

        let cleaned = provider.cleanup.lock().unwrap();
        assert_eq!(cleaned.len(), 1);
        assert_eq!(cleaned[0].value, presented[0].value);
    }

    #[tokio::test]
    async fn applies_a_per_issuer_ttl() {
        let provider = Arc::new(FakeProvider::default());
        let solver = solver_with(provider.clone());
        let mut request = request(ChallengeAction::Present);
        request.config = Some(serde_json::to_value(SolverConfig { ttl: Some(300) }).unwrap());

        solver.solve("fake", &request).await.unwrap();
        assert_eq!(provider.present.lock().unwrap()[0].ttl, 300);
    }

    #[tokio::test]
    async fn rejects_a_ttl_outside_the_supported_range() {
        let provider = Arc::new(FakeProvider::default());
        let solver = solver_with(provider);
        let mut request = request(ChallengeAction::Present);
        request.config = Some(serde_json::json!({"ttl": 10}));

        let error = solver.solve("fake", &request).await.unwrap_err();
        assert!(error.is_invalid_request());
    }

    #[tokio::test]
    async fn rejects_unknown_solvers() {
        let provider = Arc::new(FakeProvider::default());
        let solver = solver_with(provider);
        let error = solver
            .solve("missing", &request(ChallengeAction::Present))
            .await
            .unwrap_err();
        assert!(error.is_unknown_solver());
        assert!(error.to_string().contains("fake"));
    }

    #[tokio::test]
    async fn rejects_non_dns01_challenges() {
        let provider = Arc::new(FakeProvider::default());
        let solver = solver_with(provider);
        let mut request = request(ChallengeAction::Present);
        request.challenge_type = "http-01".to_owned();
        let error = solver.solve("fake", &request).await.unwrap_err();
        assert!(error.is_invalid_request());
    }

    #[tokio::test]
    async fn rejects_a_missing_resolved_zone() {
        let provider = Arc::new(FakeProvider::default());
        let solver = solver_with(provider);
        let mut request = request(ChallengeAction::Present);
        request.resolved_zone.clear();
        let error = solver.solve("fake", &request).await.unwrap_err();
        assert!(error.is_invalid_request());
        assert!(error.to_string().contains("resolvedZone"));
    }

    #[tokio::test]
    async fn propagates_provider_failures() {
        let provider = Arc::new(FakeProvider::failing(ProviderError::Request(
            "upstream unavailable".to_owned(),
        )));
        let solver = solver_with(provider);
        let error = solver
            .solve("fake", &request(ChallengeAction::Present))
            .await
            .unwrap_err();
        assert!(matches!(error, SolverError::Provider(_)));
    }

    #[tokio::test]
    async fn rejects_a_zone_outside_the_allowlist() {
        let provider = Arc::new(FakeProvider::default());
        let solver = solver_with(provider);
        let mut request = request(ChallengeAction::Present);
        request.resolved_fqdn = "_acme-challenge.other.com.".to_owned();
        request.resolved_zone = "other.com.".to_owned();
        let error = solver.solve("fake", &request).await.unwrap_err();
        assert!(error.is_forbidden());
    }

    #[tokio::test]
    async fn allows_only_the_configured_zone() {
        let provider = Arc::new(FakeProvider::default());
        let mut registry = ProviderRegistry::new();
        registry.register(provider.clone()).unwrap();
        let solver = ChallengeSolver::new(
            registry,
            3_600,
            3_600,
            SolverPolicy {
                allowed_zones: vec!["example.com".to_owned()],
                require_acme_prefix: true,
                validate_acme_value: true,
            },
        );

        let mut request = request(ChallengeAction::Present);
        request.dns_name = "*.apps.example.com".to_owned();
        request.resolved_fqdn = "_acme-challenge.apps.example.com.".to_owned();
        request.resolved_zone = "example.com.".to_owned();
        solver.solve("fake", &request).await.unwrap();
        assert_eq!(
            provider.present.lock().unwrap()[0].name,
            "_acme-challenge.apps"
        );

        let mut other = request.clone();
        other.resolved_fqdn = "_acme-challenge.apps.other.com.".to_owned();
        other.resolved_zone = "other.com.".to_owned();
        assert!(
            solver
                .solve("fake", &other)
                .await
                .unwrap_err()
                .is_forbidden()
        );
    }

    #[tokio::test]
    async fn allows_a_subdomain_scope_inside_the_authoritative_zone() {
        let provider = Arc::new(FakeProvider::default());
        let mut registry = ProviderRegistry::new();
        registry.register(provider.clone()).unwrap();
        let solver = ChallengeSolver::new(
            registry,
            3_600,
            3_600,
            SolverPolicy {
                allowed_zones: vec!["internal.artifexidearum.net".to_owned()],
                require_acme_prefix: true,
                validate_acme_value: true,
            },
        );

        let mut request = request(ChallengeAction::Present);
        request.dns_name = "*.internal.artifexidearum.net".to_owned();
        request.resolved_fqdn = "_acme-challenge.internal.artifexidearum.net.".to_owned();
        request.resolved_zone = "artifexidearum.net.".to_owned();
        solver.solve("fake", &request).await.unwrap();
        {
            let presented = provider.present.lock().unwrap();
            assert_eq!(presented.len(), 1);
            assert_eq!(presented[0].zone, "artifexidearum.net");
            assert_eq!(presented[0].name, "_acme-challenge.internal");
        }

        let mut sibling = request.clone();
        sibling.dns_name = "*.other.artifexidearum.net".to_owned();
        sibling.resolved_fqdn = "_acme-challenge.other.artifexidearum.net.".to_owned();
        assert!(
            solver
                .solve("fake", &sibling)
                .await
                .unwrap_err()
                .is_forbidden()
        );

        let mut lookalike = request;
        lookalike.dns_name = "*.notinternal.artifexidearum.net".to_owned();
        lookalike.resolved_fqdn = "_acme-challenge.notinternal.artifexidearum.net.".to_owned();
        assert!(
            solver
                .solve("fake", &lookalike)
                .await
                .unwrap_err()
                .is_forbidden()
        );
    }

    #[tokio::test]
    async fn rejects_all_zones_when_no_allowlist_is_configured() {
        let provider = Arc::new(FakeProvider::default());
        let mut registry = ProviderRegistry::new();
        registry.register(provider).unwrap();
        let solver = ChallengeSolver::new(
            registry,
            3_600,
            3_600,
            SolverPolicy {
                allowed_zones: Vec::new(),
                require_acme_prefix: true,
                validate_acme_value: true,
            },
        );
        let error = solver
            .solve("fake", &request(ChallengeAction::Present))
            .await
            .unwrap_err();
        assert!(error.is_forbidden());
        assert!(error.to_string().contains("NORDNAME_ALLOWED_ZONES"));
    }

    #[tokio::test]
    async fn rejects_non_acme_record_names() {
        let provider = Arc::new(FakeProvider::default());
        let solver = solver_with(provider);
        let mut request = request(ChallengeAction::Present);
        request.resolved_fqdn = "_dmarc.example.com.".to_owned();
        let error = solver.solve("fake", &request).await.unwrap_err();
        assert!(error.is_forbidden());
    }

    #[tokio::test]
    async fn rejects_values_that_are_not_acme_digests() {
        let provider = Arc::new(FakeProvider::default());
        let solver = solver_with(provider);
        let mut request = request(ChallengeAction::Present);
        request.key = "not-a-digest".to_owned();
        let error = solver.solve("fake", &request).await.unwrap_err();
        assert!(error.is_invalid_request());
    }

    #[tokio::test]
    async fn relaxed_policy_allows_arbitrary_txt_name_and_value() {
        let provider = Arc::new(FakeProvider::default());
        let mut registry = ProviderRegistry::new();
        registry.register(provider.clone()).unwrap();
        let solver = ChallengeSolver::new(
            registry,
            3_600,
            3_600,
            SolverPolicy {
                allowed_zones: vec!["example.com".to_owned()],
                require_acme_prefix: false,
                validate_acme_value: false,
            },
        );
        let mut request = request(ChallengeAction::Present);
        request.resolved_fqdn = "_dmarc.example.com.".to_owned();
        request.key = "arbitrary-text".to_owned();
        solver.solve("fake", &request).await.unwrap();
        assert_eq!(provider.present.lock().unwrap()[0].name, "_dmarc");
    }
}
