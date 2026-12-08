//! Entry point for `mdm-api`.

use mdm_api::{ApiConfig, serve};
use mdm_core::{DeviceCa, PolicySigningKey};
use std::net::SocketAddr;
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let mut config = ApiConfig::default();
    if let Ok(bind) = std::env::var("MDM_API_BIND") {
        config.bind_addr = bind.parse::<SocketAddr>()?;
    }
    if let Ok(db_url) = std::env::var("DATABASE_URL")
        && !db_url.trim().is_empty()
    {
        config.database_url = Some(db_url);
    }
    if let Ok(token) = std::env::var("MDM_ENROLLMENT_TOKEN")
        && !token.trim().is_empty()
    {
        config.enrollment_token = Some(token);
    }
    if let Ok(raw_key) = std::env::var("MDM_POLICY_SIGNING_KEY")
        && !raw_key.trim().is_empty()
    {
        config.policy_signing_key = Some(Arc::new(PolicySigningKey::parse_env_spec(&raw_key)?));
    }
    if let Ok(raw_ca) = std::env::var("MDM_CA_KEY")
        && !raw_ca.trim().is_empty()
    {
        config.device_ca = Some(Arc::new(DeviceCa::from_seed_base64(&raw_ca)?));
    }
    if let Ok(origins) = std::env::var("MDM_CORS_ORIGINS") {
        config.cors_origins = origins
            .split(',')
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
    }

    serve(config).await?;
    Ok(())
}
