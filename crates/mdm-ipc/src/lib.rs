//! Local IPC protocol types and HTTP client for CLI/GUI <-> `mdm-service` communication.

use chrono::{DateTime, Utc};
use mdm_core::{DeviceRecord, EnrollmentState, PackageInventory};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Default local address where `mdm-service` listens for CLI and GUI requests.
pub const DEFAULT_SERVICE_URL: &str = "http://127.0.0.1:47821";

/// Status snapshot returned by the local `mdm-service`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalServiceStatus {
    /// Current local device record.
    pub device: DeviceRecord,
    /// Configured remote Web API base URL, if any.
    pub api_url: Option<String>,
    /// Timestamp of the last successful sync with the remote Web API.
    pub last_sync: Option<DateTime<Utc>>,
}

/// Request sent by CLI or GUI to configure or update the remote Web API endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollRequest {
    /// Base URL of the remote `mdm-api` server (e.g., `https://mdm.example.com`).
    pub api_url: String,
    /// Optional enrollment token for initial registration.
    pub enrollment_token: Option<String>,
}

/// Outcome of a manual or scheduled sync triggered via the local service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncOutcome {
    /// Whether a remote API was configured and contacted.
    pub remote_synced: bool,
    /// Resulting enrollment state after the sync attempt.
    pub enrollment: EnrollmentState,
    /// Human-readable status summary.
    pub message: String,
    /// Timestamp when the sync completed.
    pub timestamp: DateTime<Utc>,
}

/// Errors returned by [`LocalServiceClient`].
#[derive(Debug, thiserror::Error)]
pub enum IpcError {
    /// Failed to construct or execute an HTTP request to the local service.
    #[error("IPC transport error: {0}")]
    Transport(#[from] reqwest::Error),

    /// Local service returned a non-success HTTP status.
    #[error("local service returned HTTP {status}: {body}")]
    ServiceRejected {
        /// HTTP status code returned by `mdm-service`.
        status: u16,
        /// Response body returned by `mdm-service`.
        body: String,
    },
}

/// Async client used by `mdm-cli` and `mdm-gui` to talk to `mdm-service`.
#[derive(Debug, Clone)]
pub struct LocalServiceClient {
    base_url: String,
    http: Client,
}

impl LocalServiceClient {
    /// Creates a new client targeting `base_url` (e.g., [`DEFAULT_SERVICE_URL`]).
    ///
    /// # Errors
    ///
    /// Returns [`IpcError::Transport`] if the underlying HTTP client cannot be constructed.
    pub fn new(base_url: impl Into<String>) -> Result<Self, IpcError> {
        let http = Client::builder()
            .use_rustls_tls()
            .timeout(Duration::from_secs(10))
            .build()?;
        let base_url = base_url.into().trim_end_matches('/').to_owned();
        Ok(Self { base_url, http })
    }

    /// Returns the normalized base URL configured for this client.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Fetches the current status from the local service.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on network failure or non-2xx responses.
    pub async fn status(&self) -> Result<LocalServiceStatus, IpcError> {
        let url = format!("{}/v1/status", self.base_url);
        let resp = self.http.get(url).send().await?;
        parse_json_response(resp).await
    }

    /// Enrolls or reconfigures the local service to sync with a remote Web API.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on network failure or non-2xx responses.
    pub async fn enroll(&self, req: &EnrollRequest) -> Result<LocalServiceStatus, IpcError> {
        let url = format!("{}/v1/enroll", self.base_url);
        let resp = self.http.post(url).json(req).send().await?;
        parse_json_response(resp).await
    }

    /// Triggers an immediate sync with the configured remote Web API.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on network failure or non-2xx responses.
    pub async fn sync(&self) -> Result<SyncOutcome, IpcError> {
        let url = format!("{}/v1/sync", self.base_url);
        let resp = self.http.post(url).send().await?;
        parse_json_response(resp).await
    }

    /// Fetches the latest local package and security advisory inventory.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on network failure or non-2xx responses.
    pub async fn packages(&self, security_only: bool) -> Result<PackageInventory, IpcError> {
        let url = if security_only {
            format!("{}/v1/packages?security_only=true", self.base_url)
        } else {
            format!("{}/v1/packages", self.base_url)
        };
        let resp = self.http.get(url).send().await?;
        parse_json_response(resp).await
    }
}

async fn parse_json_response<T: for<'de> Deserialize<'de>>(
    resp: reqwest::Response,
) -> Result<T, IpcError> {
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(IpcError::ServiceRejected {
            status: status.as_u16(),
            body,
        });
    }
    Ok(resp.json::<T>().await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_trims_trailing_slash() {
        let client =
            LocalServiceClient::new("http://127.0.0.1:47821/").expect("build local IPC client");
        assert_eq!(client.base_url(), "http://127.0.0.1:47821");
    }
}
