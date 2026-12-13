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
            Arc::new(
                KubernetesAuthorizer::new(
                    api_url,
                    Some(ca),
                    config.auth.token_file.clone(),
                    config.group_name.clone(),
                    config.solver_name.clone(),
                )
                .context("could not initialise Kubernetes request authorization")?,
            )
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
        ttl = config.nordname.default_ttl,
        allowed_zones = %config.allowed_zones.join(","),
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

    acme_solver::server::serve(&config, build_router(state)).await
}

fn init_tracing() {
    use std::io::IsTerminal;

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .with_ansi(std::io::stderr().is_terminal())
        .with_writer(std::io::stderr)
        .init();
}
