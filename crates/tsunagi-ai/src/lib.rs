//! Local providers and the HTTP gateway for authenticated mesh inference.
mod availability;
pub mod broker;
pub mod cli_discovery;
mod codex;
pub mod codex_cli;
pub mod conversation;
mod gateway;
mod local_api;
mod native;
mod owner;
mod provider;
mod registry;
pub use codex::{cli_worker, worker as codex_worker};
mod management;
mod metrics;
pub use registry::{Endpoint, Registry};

/// HTTP client with an explicit ring provider and the operating system trust store.
pub fn http_client() -> Result<reqwest::ClientBuilder, String> {
    use rustls_platform_verifier::BuilderVerifierExt;
    let tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_platform_verifier()
    .map_err(|e| e.to_string())?
    .with_no_client_auth();
    Ok(reqwest::Client::builder().tls_backend_preconfigured(tls))
}
pub use management::{Command, EndpointRow, Measurement, Model, Service, Snapshot};
