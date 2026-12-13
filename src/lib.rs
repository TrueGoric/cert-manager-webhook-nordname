//! A cert-manager ACME DNS-01 webhook solver for NordName.
//!
//! cert-manager talks to an external DNS-01 solver through the Kubernetes
//! aggregated API server. The controller creates a `ChallengePayload` in the
//! group configured on the `Issuer`; the API server proxies that request to
//! this process, which presents or cleans up the challenge TXT record with a
//! DNS provider.
//!
//! The protocol types live in [`webhook`], provider-independent challenge
//! handling lives in [`solver`], and the NordName integration lives in
//! [`provider::nordname`].

pub mod auth;
pub mod config;
pub mod logging;
pub mod provider;
pub mod rate_limit;
pub mod server;
pub mod solver;
pub mod webhook;
