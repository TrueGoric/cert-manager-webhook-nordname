//! HTTP surface expected by cert-manager and the Kubernetes API server.

pub mod protocol;

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{DefaultBodyLimit, Extension, Path, Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode, header::CACHE_CONTROL};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use axum_server::tls::TlsInfo;
use serde::Serialize;
use tokio::sync::Semaphore;
use tower_http::timeout::TimeoutLayer;

use crate::auth::{AuthError, CallerRequest, Identity, RequestAuthorizer};
use crate::logging::sanitize_log_value;
use crate::rate_limit::RateLimiter;
use crate::solver::{ChallengeSolver, SolverError};
use protocol::{ChallengePayload, ChallengeResponse};

#[derive(Clone)]
pub struct AppState {
    pub group_name: String,
    pub solver: Arc<ChallengeSolver>,
    pub authorizer: Arc<dyn RequestAuthorizer>,
    pub rate_limiter: Arc<RateLimiter>,
    pub semaphore: Arc<Semaphore>,
    pub request_timeout: Duration,
}

pub fn build_router(state: AppState) -> Router {
    let request_timeout = state.request_timeout + Duration::from_secs(15);
    let challenge_router = Router::new()
        .route("/apis/{group}/v1alpha1/{solver}", post(challenge))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            authorize_request,
        ));

    Router::new()
        .route("/healthz", get(healthz))
        .route("/livez", get(healthz))
        .route("/readyz", get(readyz))
        .route("/apis/{group}", get(api_group))
        .route("/apis/{group}/v1alpha1", get(api_resources))
        .merge(challenge_router)
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            request_timeout,
        ))
        .layer(middleware::from_fn(observe_request))
        .with_state(state)
}

async fn observe_request(request: Request, next: Next) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let api_request = path.starts_with("/apis/");
    let started = Instant::now();
    let mut response = next.run(request).await;
    let status = response.status().as_u16();
    let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    if api_request {
        tracing::info!(
            method = %method,
            path = %sanitize_log_value(&path, 512),
            status,
            latency_ms,
            "request completed"
        );
    } else {
        tracing::debug!(
            method = %method,
            path = %sanitize_log_value(&path, 512),
            status,
            latency_ms,
            "request completed"
        );
    }

    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    response
}

async fn authorize_request(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    let auth_result = {
        let client_certificate = request
            .extensions()
            .get::<Arc<TlsInfo>>()
            .and_then(|info| info.peer_certificates.first())
            .cloned();
        let caller = CallerRequest {
            client_certificate: client_certificate.as_deref(),
            headers: request.headers(),
        };
        state.authorizer.authorize(&caller).await
    };
    match auth_result {
        Ok(identity) => {
            request.extensions_mut().insert(identity);
            next.run(request).await
        }
        Err(AuthError::Unauthenticated(message)) => {
            tracing::warn!(
                reason = %sanitize_log_value(&message, 256),
                "rejected an unauthenticated request"
            );
            kube_status(StatusCode::UNAUTHORIZED, message)
        }
        Err(AuthError::Forbidden(message)) => {
            tracing::warn!(
                reason = %sanitize_log_value(&message, 256),
                "rejected an unauthorized request"
            );
            kube_status(StatusCode::FORBIDDEN, message)
        }
        Err(AuthError::Unavailable(message)) => {
            tracing::error!(
                error = %sanitize_log_value(&message, 512),
                "authorization service unavailable"
            );
            kube_status(
                StatusCode::SERVICE_UNAVAILABLE,
                "authorization service unavailable",
            )
        }
    }
}

async fn healthz() -> &'static str {
    "ok"
}

async fn readyz(State(state): State<AppState>) -> Response {
    if state.solver.providers().is_empty() {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "no DNS providers are registered\n",
        )
            .into_response()
    } else {
        "ok".into_response()
    }
}

async fn api_group(State(state): State<AppState>, Path(group): Path<String>) -> Response {
    if group != state.group_name {
        return kube_status(
            StatusCode::NOT_FOUND,
            format!(
                "API group {group:?} is not served by this webhook (expected {:?})",
                state.group_name
            ),
        );
    }

    let version = GroupVersionForDiscovery {
        group_version: format!("{group}/v1alpha1"),
        version: "v1alpha1",
    };
    Json(ApiGroup {
        kind: "APIGroup",
        api_version: "v1",
        name: group,
        versions: vec![version.clone()],
        preferred_version: version,
    })
    .into_response()
}

async fn api_resources(State(state): State<AppState>, Path(group): Path<String>) -> Response {
    if group != state.group_name {
        return kube_status(
            StatusCode::NOT_FOUND,
            format!(
                "API group {group:?} is not served by this webhook (expected {:?})",
                state.group_name
            ),
        );
    }

    let resources = state
        .solver
        .providers()
        .names()
        .into_iter()
        .map(|name| ApiResource {
            singular_name: name.clone(),
            name,
            namespaced: false,
            kind: "ChallengePayload",
            verbs: vec!["create"],
        })
        .collect();

    Json(ApiResourceList {
        kind: "APIResourceList",
        api_version: "v1",
        group_version: format!("{group}/v1alpha1"),
        resources,
    })
    .into_response()
}

async fn challenge(
    State(state): State<AppState>,
    Path((group, solver)): Path<(String, String)>,
    Extension(identity): Extension<Identity>,
    payload: Result<Json<ChallengePayload>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if group != state.group_name {
        return kube_status(
            StatusCode::NOT_FOUND,
            format!(
                "API group {group:?} is not served by this webhook (expected {:?})",
                state.group_name
            ),
        );
    }

    let Json(payload) = match payload {
        Ok(payload) => payload,
        Err(rejection) => {
            return kube_status(
                StatusCode::BAD_REQUEST,
                format!("invalid ChallengePayload: {rejection}"),
            );
        }
    };

    let request = match payload.request {
        Some(request) => request,
        None => {
            return kube_status(
                StatusCode::BAD_REQUEST,
                "the ChallengePayload does not contain a request",
            );
        }
    };

    if !state.rate_limiter.try_acquire() {
        tracing::warn!(
            user = %sanitize_log_value(&identity.username, 128),
            uid = %sanitize_log_value(&request.uid, 128),
            "challenge rate limit exceeded"
        );
        return kube_status(
            StatusCode::TOO_MANY_REQUESTS,
            "challenge rate limit exceeded",
        );
    }
    let _permit = match state.semaphore.try_acquire() {
        Ok(permit) => permit,
        Err(_) => {
            tracing::warn!(
                user = %sanitize_log_value(&identity.username, 128),
                uid = %sanitize_log_value(&request.uid, 128),
                "too many concurrent challenges"
            );
            return kube_status(
                StatusCode::TOO_MANY_REQUESTS,
                "too many concurrent challenges",
            );
        }
    };

    let api_version = format!("{}/v1alpha1", state.group_name);
    let uid = request.uid.clone();

    tracing::info!(
        user = %sanitize_log_value(&identity.username, 128),
        groups = identity.groups.len(),
        uid = %sanitize_log_value(&uid, 128),
        solver = %sanitize_log_value(&solver, 128),
        "authorized challenge request"
    );

    let result =
        match tokio::time::timeout(state.request_timeout, state.solver.solve(&solver, &request))
            .await
        {
            Ok(result) => result,
            Err(_) => {
                tracing::error!(
                    user = %sanitize_log_value(&identity.username, 128),
                    uid = %sanitize_log_value(&uid, 128),
                    solver = %sanitize_log_value(&solver, 128),
                    "challenge processing timed out"
                );
                return kube_status(
                    StatusCode::GATEWAY_TIMEOUT,
                    "challenge processing timed out",
                );
            }
        };

    match result {
        Ok(()) => Json(ChallengePayload::response(
            api_version,
            ChallengeResponse::success(uid),
        ))
        .into_response(),
        Err(error)
            if error.is_unknown_solver() || error.is_invalid_request() || error.is_forbidden() =>
        {
            let status = if error.is_unknown_solver() {
                StatusCode::NOT_FOUND
            } else if error.is_forbidden() {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::BAD_REQUEST
            };
            tracing::warn!(
                user = %sanitize_log_value(&identity.username, 128),
                uid = %sanitize_log_value(&uid, 128),
                solver = %sanitize_log_value(&solver, 128),
                error = %sanitize_log_value(&error.to_string(), 512),
                "rejected the challenge request"
            );
            kube_status(status, error.to_string())
        }
        Err(SolverError::Provider(error)) => {
            tracing::error!(
                user = %sanitize_log_value(&identity.username, 128),
                uid = %sanitize_log_value(&uid, 128),
                solver = %sanitize_log_value(&solver, 128),
                error = %sanitize_log_value(&error.to_string(), 512),
                "DNS provider failed to handle the challenge"
            );
            // cert-manager expects an HTTP 200 with response.success=false for
            // provider failures; it surfaces response.status.message.
            Json(ChallengePayload::response(
                api_version,
                ChallengeResponse::failure(uid, error.to_string()),
            ))
            .into_response()
        }
        Err(error) => kube_status(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ApiGroup {
    kind: &'static str,
    api_version: &'static str,
    name: String,
    versions: Vec<GroupVersionForDiscovery>,
    preferred_version: GroupVersionForDiscovery,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct GroupVersionForDiscovery {
    group_version: String,
    version: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ApiResourceList {
    kind: &'static str,
    api_version: &'static str,
    group_version: String,
    resources: Vec<ApiResource>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ApiResource {
    name: String,
    singular_name: String,
    namespaced: bool,
    kind: &'static str,
    verbs: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct KubeStatus {
    kind: &'static str,
    api_version: &'static str,
    status: &'static str,
    message: String,
    code: u16,
}

fn kube_status(code: StatusCode, message: impl Into<String>) -> Response {
    (
        code,
        Json(KubeStatus {
            kind: "Status",
            api_version: "v1",
            status: "Failure",
            message: message.into(),
            code: code.as_u16(),
        }),
    )
        .into_response()
}
