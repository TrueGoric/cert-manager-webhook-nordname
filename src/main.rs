use std::sync::Arc;

use anyhow::Context;
use tokio::sync::Semaphore;
use tracing_subscriber::EnvFilter;

use acme_solver::auth::{DisabledAuthorizer, KubernetesAuthorizer, RequestAuthorizer};
use acme_solver::config::{AuthMode, Config, MAX_TTL};
use acme_solver::provider::ProviderRegistry;
use acme_solver::provider::nordname::NordNameProvider;
use acme_solver::rate_limit::RateLimiter;
use acme_solver::solver::{ChallengeSolver, SolverPolicy};
use acme_solver::webhook::{AppState, build_router};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    init_tracing();

    // rustls 0.23 requires an explicitly installed provider when more than one
    // crypto backend is compiled in. The binary deliberately uses ring.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let config = Config::from_env().context("invalid configuration")?;

    let mut requestheader_ca_pem: Option<Vec<u8>> = None;
    let authorizer: Arc<dyn RequestAuthorizer> = match config.auth.mode {
        AuthMode::Kubernetes => {
            let api_url = config
                .auth
                .api_url
                .clone()
                .context("KUBERNETES_API_URL or KUBERNETES_SERVICE_HOST/PORT is required")?;
            let ca = std::fs::read(&config.auth.ca_file).with_context(|| {
                format!(
                    "could not read the Kubernetes CA file {}",
                    config.auth.ca_file.display()
                )
            })?;
            let (authorizer, client_ca_pem) = KubernetesAuthorizer::from_cluster(
                api_url,
                Some(ca),
                config.auth.token_file.clone(),
                config.group_name.clone(),
                config.solver_name.clone(),
            )
            .await
            .context("could not initialise Kubernetes request authorization")?;
            requestheader_ca_pem = Some(client_ca_pem);
            Arc::new(authorizer)
        }
        AuthMode::Disabled => {
            tracing::warn!(
                "AUTH_MODE=disabled: the challenge endpoint does not authenticate callers; \
                 this is only safe for local development"
            );
            Arc::new(DisabledAuthorizer)
        }
    };

    let mut providers = ProviderRegistry::new();
    let nordname = NordNameProvider::new(config.nordname.clone())
        .context("could not initialise the NordName provider")?;
    providers
        .register_as(config.solver_name.clone(), Arc::new(nordname))
        .context("could not register the NordName provider")?;

    if config.allowed_zones.is_empty() {
        tracing::warn!("NORDNAME_ALLOWED_ZONES is empty: every DNS-01 challenge will be rejected");
    }

    tracing::info!(
        group = %config.group_name,
        solvers = %providers.names().join(", "),
        auth_mode = ?config.auth.mode,
        bind_addr = %config.bind_addr,
        tls = config.tls_cert_file.is_some(),
        ttl = config.nordname.default_ttl,
        allowed_zones = %config.allowed_zones.join(","),
        require_acme_prefix = config.require_acme_prefix,
        validate_acme_value = config.validate_acme_value,
        max_concurrent = config.max_concurrent as u64,
        request_timeout_secs = config.request_timeout.as_secs(),
        rate_limit_per_minute = config.rate_limit_per_minute,
        nordname_api_scheme = config.nordname.base_url.scheme(),
        nordname_api_host = %config.nordname.base_url.host_str().unwrap_or("<unknown>"),
        nordname_api_port = ?config.nordname.base_url.port(),
        nordname_max_attempts = config.nordname.max_attempts,
        max_response_bytes = config.nordname.max_response_bytes as u64,
        customer_uuid_configured = config.nordname.customer_uuid.is_some(),
        requestheader_client_auth = requestheader_ca_pem.is_some(),
        "starting the cert-manager ACME DNS-01 webhook"
    );

    let solver = Arc::new(ChallengeSolver::new(
        providers,
        config.nordname.default_ttl,
        MAX_TTL,
        SolverPolicy {
            allowed_zones: config.allowed_zones.clone(),
            require_acme_prefix: config.require_acme_prefix,
            validate_acme_value: config.validate_acme_value,
        },
    ));
    let state = AppState {
        group_name: config.group_name.clone(),
        solver,
        authorizer,
        rate_limiter: Arc::new(RateLimiter::new(config.rate_limit_per_minute)),
        semaphore: Arc::new(Semaphore::new(config.max_concurrent)),
        request_timeout: config.request_timeout,
    };

    acme_solver::server::serve(
        &config,
        build_router(state),
        requestheader_ca_pem.as_deref(),
    )
    .await
}

fn init_tracing() {
    use std::io::IsTerminal;

    let mut filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    // Third-party HTTP crates can log request URLs at debug level, and some of
    // those URLs contain query parameters. Keep them quiet so the webhook's own
    // redacted logs are the only source of request detail.
    for directive in [
        "reqwest=warn",
        "hyper=warn",
        "hyper_util=warn",
        "h2=warn",
        "rustls=warn",
        "tower_http=warn",
    ] {
        if let Ok(directive) = directive.parse() {
            filter = filter.add_directive(directive);
        }
    }

    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .with_ansi(std::io::stderr().is_terminal())
        .with_writer(std::io::stderr)
        .init();
}
