use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::Context;
use axum::Router;
use axum_server::Handle;
use axum_server::tls_rustls::RustlsConfig;

use crate::config::Config;

const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Serve the webhook. TLS is required in Kubernetes because the APIService
/// points at an HTTPS service; plain HTTP is kept for local development and
/// integration testing.
pub async fn serve(config: &Config, router: Router) -> anyhow::Result<()> {
    let handle: Handle<SocketAddr> = Handle::new();
    spawn_shutdown_handler(handle.clone());

    match (&config.tls_cert_file, &config.tls_key_file) {
        (Some(cert), Some(key)) => {
            let tls = RustlsConfig::from_pem_file(cert, key)
                .await
                .with_context(|| {
                    format!(
                        "could not load the TLS certificate {} and key {}",
                        cert.display(),
                        key.display()
                    )
                })?;

            spawn_certificate_reloader(tls.clone(), cert.clone(), key.clone());

            tracing::info!(
                addr = %config.bind_addr,
                group = %config.group_name,
                cert = %cert.display(),
                "listening with TLS"
            );

            let mut server = axum_server::bind_rustls(config.bind_addr, tls)
                .handle(handle)
                .first_request_timeout(Some(HEADER_READ_TIMEOUT));
            server
                .http_builder()
                .http1()
                .header_read_timeout(Some(HEADER_READ_TIMEOUT));
            server
                .serve(router.into_make_service())
                .await
                .context("HTTPS server failed")
        }
        _ => {
            if !config.allow_insecure_http {
                anyhow::bail!(
                    "TLS_CERT_FILE and TLS_KEY_FILE are not set; plaintext serving is \
                     disabled. Set ALLOW_INSECURE_HTTP=true only for local development"
                );
            }
            tracing::warn!(
                addr = %config.bind_addr,
                "TLS is disabled; this mode is only suitable for local development"
            );
            let mut server = axum_server::bind(config.bind_addr)
                .handle(handle)
                .first_request_timeout(Some(HEADER_READ_TIMEOUT));
            server
                .http_builder()
                .http1()
                .header_read_timeout(Some(HEADER_READ_TIMEOUT));
            server
                .serve(router.into_make_service())
                .await
                .context("HTTP server failed")
        }
    }
}

fn spawn_shutdown_handler(handle: Handle<SocketAddr>) {
    tokio::spawn(async move {
        shutdown_signal().await;
        tracing::info!("shutdown signal received");
        handle.graceful_shutdown(Some(Duration::from_secs(10)));
    });
}

fn spawn_certificate_reloader(tls: RustlsConfig, cert: PathBuf, key: PathBuf) {
    tokio::spawn(async move {
        let mut last_modified = pair_mtime(&cert, &key);
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let modified = pair_mtime(&cert, &key);
            if modified.is_some() && modified != last_modified {
                match tls.reload_from_pem_file(&cert, &key).await {
                    Ok(()) => {
                        tracing::info!(
                            cert = %cert.display(),
                            "reloaded the webhook serving certificate"
                        );
                        last_modified = modified;
                    }
                    Err(error) => {
                        tracing::error!(
                            error = %error,
                            "could not reload the webhook serving certificate; keeping the old one"
                        );
                    }
                }
            }
        }
    });
}

fn pair_mtime(cert: &Path, key: &Path) -> Option<(SystemTime, SystemTime)> {
    let cert = std::fs::metadata(cert).ok()?.modified().ok()?;
    let key = std::fs::metadata(key).ok()?.modified().ok()?;
    Some((cert, key))
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        match signal(SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = terminate.recv() => {}
                }
            }
            Err(error) => {
                tracing::error!(
                    error = %error,
                    "could not install the SIGTERM handler; waiting for ctrl-c"
                );
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
