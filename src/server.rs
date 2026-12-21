use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{Context, anyhow};
use axum::Router;
use axum_server::Handle;
use axum_server::tls_rustls::RustlsConfig;
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ServerConfig, WebPkiClientVerifier};

use crate::config::Config;

const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const ALPN_PROTOCOLS: [&[u8]; 2] = [b"h2", b"http/1.1"];

/// Serve the webhook. TLS is required in Kubernetes because the APIService
/// points at an HTTPS service; plain HTTP is kept for local development and
/// integration testing.
///
/// When `client_ca_pem` is set, the TLS listener verifies kube-apiserver proxy
/// client certificates against it. Client certificates are optional at the TLS
/// layer so kubelet health probes can connect without one; the challenge
/// endpoint still requires a verified proxy certificate in [`crate::auth`].
pub async fn serve(
    config: &Config,
    router: Router,
    client_ca_pem: Option<&[u8]>,
) -> anyhow::Result<()> {
    let handle: Handle<SocketAddr> = Handle::new();
    spawn_shutdown_handler(handle.clone());

    match (&config.tls_cert_file, &config.tls_key_file) {
        (Some(cert), Some(key)) => {
            let server_config =
                build_server_config(cert, key, client_ca_pem).with_context(|| {
                    format!(
                        "could not build the TLS configuration from {} and {}",
                        cert.display(),
                        key.display()
                    )
                })?;
            let tls = RustlsConfig::from_config(Arc::new(server_config));

            spawn_certificate_reloader(
                tls.clone(),
                cert.clone(),
                key.clone(),
                client_ca_pem.map(<[u8]>::to_vec),
            );

            tracing::info!(
                addr = %config.bind_addr,
                group = %config.group_name,
                cert = %cert.display(),
                client_certificate_auth = client_ca_pem.is_some(),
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

fn build_server_config(
    cert_path: &Path,
    key_path: &Path,
    client_ca_pem: Option<&[u8]>,
) -> anyhow::Result<ServerConfig> {
    let cert_pem = std::fs::read(cert_path).with_context(|| {
        format!(
            "could not read the serving certificate {}",
            cert_path.display()
        )
    })?;
    let certificates: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| {
            anyhow!(
                "the serving certificate {} is not valid PEM",
                cert_path.display()
            )
        })?;
    if certificates.is_empty() {
        anyhow::bail!(
            "the serving certificate {} contains no certificates",
            cert_path.display()
        );
    }

    let key_pem = std::fs::read(key_path)
        .with_context(|| format!("could not read the serving key {}", key_path.display()))?;
    let key = PrivateKeyDer::from_pem_slice(&key_pem)
        .map_err(|_| anyhow!("the serving key {} is not valid PEM", key_path.display()))?;

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .context("could not configure TLS protocol versions")?;

    let builder = match client_ca_pem {
        Some(ca_pem) => {
            let ca_certificates: Vec<CertificateDer<'static>> =
                CertificateDer::pem_slice_iter(ca_pem)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| anyhow!("requestheader-client-ca-file is not valid PEM"))?;
            let mut roots = RootCertStore::empty();
            let (added, ignored) = roots.add_parsable_certificates(ca_certificates);
            if added == 0 {
                anyhow::bail!("requestheader-client-ca-file contains no valid CA certificates");
            }
            if ignored > 0 {
                anyhow::bail!(
                    "requestheader-client-ca-file contains {ignored} invalid CA certificate(s)"
                );
            }
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .allow_unauthenticated()
                .build()
                .map_err(|e| anyhow!("could not configure client certificate verification: {e}"))?;
            builder.with_client_cert_verifier(verifier)
        }
        None => builder.with_no_client_auth(),
    };

    let mut server_config = builder
        .with_single_cert(certificates, key)
        .context("could not configure the serving certificate and key")?;
    server_config.alpn_protocols = ALPN_PROTOCOLS.iter().map(|proto| proto.to_vec()).collect();
    Ok(server_config)
}

fn spawn_shutdown_handler(handle: Handle<SocketAddr>) {
    tokio::spawn(async move {
        shutdown_signal().await;
        tracing::info!("shutdown signal received");
        handle.graceful_shutdown(Some(Duration::from_secs(10)));
    });
}

fn spawn_certificate_reloader(
    tls: RustlsConfig,
    cert: PathBuf,
    key: PathBuf,
    client_ca_pem: Option<Vec<u8>>,
) {
    tokio::spawn(async move {
        let mut last_modified = pair_mtime(&cert, &key);
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let modified = pair_mtime(&cert, &key);
            if modified.is_some() && modified != last_modified {
                match build_server_config(&cert, &key, client_ca_pem.as_deref()) {
                    Ok(server_config) => {
                        tls.reload_from_config(Arc::new(server_config));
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
