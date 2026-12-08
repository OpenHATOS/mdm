//! Local `OpenHATOS` MDM daemon (`mdm-serviced`).
//!
//! Exposes a localhost IPC HTTP API for `mdm-cli` and `mdm-gui`, manages local device
//! state and read-only Fedora `dnf5`/`rpm` package inventory, and optionally syncs with
//! a remote `mdm-api` server when configured.

pub mod fedora_packages;

use axum::{
    Json, Router,
    extract::{Query, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use mdm_core::{
    DeviceId, DeviceRecord, DeviceSpec, DeviceStatus, EnrollmentState, FormFactor,
    PackageInventory, PackageSummary, Platform, ProblemDetails, SyncRequest, SyncResponse,
};
use mdm_ipc::{EnrollRequest, LocalServiceStatus, SyncOutcome};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tower_http::{limit::RequestBodyLimitLayer, timeout::TimeoutLayer, trace::TraceLayer};

/// Configuration for the local MDM service.
#[derive(Debug, Clone)]
pub struct ServiceConfig {
    /// Local socket address for CLI/GUI IPC.
    pub bind_addr: SocketAddr,
    /// Optional remote `mdm-api` base URL.
    pub api_url: Option<String>,
    /// Optional shared enrollment token sent to `mdm-api`.
    pub enrollment_token: Option<String>,
    /// Local device hostname.
    pub hostname: String,
    /// Detected or configured OS platform.
    pub platform: Platform,
    /// Device form factor.
    pub form_factor: FormFactor,
    /// Optional path to persist device identity and enrollment configuration.
    pub state_path: Option<PathBuf>,
    /// Whether to invoke read-only `rpm`/`dnf5` commands to collect package inventory.
    pub collect_packages: bool,
    /// Optional background sync interval in seconds (`0` disables background sync).
    pub sync_interval_secs: u64,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 47821)),
            api_url: None,
            enrollment_token: None,
            hostname: "fedora-workstation".to_owned(),
            platform: Platform::Fedora,
            form_factor: FormFactor::Desktop,
            state_path: None,
            collect_packages: false,
            sync_interval_secs: 0,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedState {
    device_id: DeviceId,
    api_url: Option<String>,
    enrollment_token: Option<String>,
}

#[derive(Debug)]
struct InnerState {
    device: DeviceRecord,
    api_url: Option<String>,
    enrollment_token: Option<String>,
    last_sync: Option<DateTime<Utc>>,
    packages: Option<PackageInventory>,
}

/// Shared state for the local MDM daemon.
#[derive(Debug, Clone)]
pub struct ServiceState {
    inner: Arc<RwLock<InnerState>>,
    http: Client,
    state_path: Option<PathBuf>,
    collect_packages: bool,
}

impl ServiceState {
    /// Creates a new [`ServiceState`] initialized from [`ServiceConfig`], loading
    /// persisted identity/config if `state_path` exists.
    ///
    /// # Panics
    ///
    /// Panics only if the `rustls` TLS backend fails to initialize.
    #[must_use]
    pub fn new(config: &ServiceConfig) -> Self {
        let http = Client::builder()
            .use_rustls_tls()
            .timeout(Duration::from_secs(20))
            .build()
            .expect("initialize rustls HTTP client");

        let persisted = config.state_path.as_deref().and_then(load_persisted_state);

        let device_id = persisted
            .as_ref()
            .map_or_else(DeviceId::new, |p| p.device_id);
        let api_url = config
            .api_url
            .clone()
            .or_else(|| persisted.as_ref().and_then(|p| p.api_url.clone()))
            .map(|u| u.trim_end_matches('/').to_owned());
        let enrollment_token = config
            .enrollment_token
            .clone()
            .or_else(|| persisted.as_ref().and_then(|p| p.enrollment_token.clone()));

        let enrollment = if api_url.is_some() {
            EnrollmentState::Pending
        } else {
            EnrollmentState::Standalone
        };

        let os_version = fedora_packages::detect_os_version(env!("CARGO_PKG_VERSION"));

        let device = DeviceRecord {
            id: device_id,
            hostname: config.hostname.clone(),
            platform: config.platform,
            form_factor: config.form_factor,
            enrollment,
            spec: DeviceSpec::default(),
            status: DeviceStatus {
                os_version,
                compliant: true,
                last_seen: Utc::now(),
                package_summary: PackageSummary::default(),
                facts: BTreeMap::from([("agent".to_owned(), "mdm-serviced".to_owned())]),
            },
        };

        let state = Self {
            inner: Arc::new(RwLock::new(InnerState {
                device,
                api_url,
                enrollment_token,
                last_sync: None,
                packages: None,
            })),
            http,
            state_path: config.state_path.clone(),
            collect_packages: config.collect_packages,
        };

        if let Some(path) = &state.state_path {
            let snapshot = PersistedState {
                device_id,
                api_url: config.api_url.clone(),
                enrollment_token: config.enrollment_token.clone(),
            };
            if !path.exists()
                && let Err(err) = save_persisted_state(path, &snapshot)
            {
                tracing::warn!(%err, path = %path.display(), "unable to persist initial state");
            }
        }

        state
    }

    /// Refreshes local Fedora package inventory when `collect_packages` is enabled.
    pub async fn refresh_packages(&self) {
        if !self.collect_packages {
            return;
        }
        let collected =
            tokio::task::spawn_blocking(fedora_packages::collect_fedora_inventory).await;
        match collected {
            Ok(Ok(inventory)) => {
                let mut guard = self.inner.write().await;
                guard.device.status.package_summary = inventory.summary.clone();
                guard.device.status.compliant = inventory.summary.security_updates_count == 0;
                guard.device.status.last_seen = inventory.collected_at;
                guard.packages = Some(inventory);
            }
            Ok(Err(err)) => {
                tracing::warn!(%err, "package inventory collection failed");
            }
            Err(err) => {
                tracing::error!(%err, "package inventory worker panicked");
            }
        }
    }

    async fn persist_current(&self) {
        let Some(path) = &self.state_path else {
            return;
        };
        let snapshot = {
            let guard = self.inner.read().await;
            PersistedState {
                device_id: guard.device.id,
                api_url: guard.api_url.clone(),
                enrollment_token: guard.enrollment_token.clone(),
            }
        };
        if let Err(err) = save_persisted_state(path, &snapshot) {
            tracing::warn!(%err, path = %path.display(), "failed to persist state");
        }
    }
}

fn load_persisted_state(path: &Path) -> Option<PersistedState> {
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn save_persisted_state(path: &Path, state: &PersistedState) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(state).map_err(std::io::Error::other)?;
    std::fs::write(path, json)
}

#[derive(Debug, Deserialize)]
struct PackagesQuery {
    #[serde(default)]
    security_only: bool,
}

/// Builds the local IPC [`Router`].
pub fn build_router(state: ServiceState) -> Router {
    Router::new()
        .route("/v1/health", get(health))
        .route("/v1/status", get(get_status))
        .route("/v1/packages", get(get_packages))
        .route("/v1/enroll", post(enroll))
        .route("/v1/sync", post(trigger_sync))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(60),
        ))
        .layer(RequestBodyLimitLayer::new(1024 * 1024))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

/// Runs the local IPC HTTP server (and optional background sync loop) until shutdown.
///
/// # Errors
///
/// Returns an [`std::io::Error`] if binding or serving fails.
pub async fn serve(config: ServiceConfig) -> std::io::Result<()> {
    let bind_addr = config.bind_addr;
    let sync_interval = config.sync_interval_secs;
    let state = ServiceState::new(&config);

    // Collect an initial package snapshot in the background so IPC is immediately responsive.
    let init_state = state.clone();
    tokio::spawn(async move {
        init_state.refresh_packages().await;
    });

    if sync_interval > 0 {
        let bg_state = state.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(sync_interval));
            interval.tick().await;
            loop {
                interval.tick().await;
                let _ = perform_sync(&bg_state).await;
            }
        });
    }

    let app = build_router(state);
    tracing::info!(%bind_addr, api_url = ?config.api_url, "starting mdm-serviced");
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
}

async fn health() -> &'static str {
    "ok"
}

async fn get_status(State(state): State<ServiceState>) -> Json<LocalServiceStatus> {
    let guard = state.inner.read().await;
    Json(LocalServiceStatus {
        device: guard.device.clone(),
        api_url: guard.api_url.clone(),
        last_sync: guard.last_sync,
    })
}

async fn get_packages(
    State(state): State<ServiceState>,
    Query(query): Query<PackagesQuery>,
) -> Json<PackageInventory> {
    let guard = state.inner.read().await;
    let mut inv = guard.packages.clone().unwrap_or_else(|| {
        PackageInventory::from_parts(Utc::now(), Vec::new(), Vec::new(), Vec::new())
    });

    if query.security_only {
        inv.installed.clear();
        inv.updates.retain(|u| u.advisory_id.is_some());
    }
    Json(inv)
}

async fn enroll(
    State(state): State<ServiceState>,
    Json(req): Json<EnrollRequest>,
) -> impl IntoResponse {
    let trimmed = req.api_url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        let problem = ProblemDetails::new(
            "https://openhatos.org/problems/invalid-api-url",
            "Invalid API URL",
            StatusCode::BAD_REQUEST.as_u16(),
            "api_url must not be empty",
        );
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!(problem))).into_response();
    }

    let snapshot = {
        let mut guard = state.inner.write().await;
        guard.api_url = Some(trimmed.to_owned());
        if req.enrollment_token.is_some() {
            guard.enrollment_token = req.enrollment_token;
        }
        guard.device.enrollment = EnrollmentState::Pending;

        LocalServiceStatus {
            device: guard.device.clone(),
            api_url: guard.api_url.clone(),
            last_sync: guard.last_sync,
        }
    };
    state.persist_current().await;

    (StatusCode::OK, Json(snapshot)).into_response()
}

async fn trigger_sync(State(state): State<ServiceState>) -> impl IntoResponse {
    match perform_sync(&state).await {
        Ok(outcome) => (StatusCode::OK, Json(outcome)).into_response(),
        Err((status, problem)) => (status, Json(problem)).into_response(),
    }
}

async fn perform_sync(state: &ServiceState) -> Result<SyncOutcome, (StatusCode, ProblemDetails)> {
    state.refresh_packages().await;

    let (api_url, token, payload) = {
        let mut guard = state.inner.write().await;
        guard.device.status.last_seen = Utc::now();
        let Some(url) = guard.api_url.clone() else {
            return Ok(SyncOutcome {
                remote_synced: false,
                enrollment: guard.device.enrollment,
                message: "No remote API configured; running in standalone mode.".to_owned(),
                timestamp: Utc::now(),
            });
        };

        let payload = SyncRequest {
            device_id: guard.device.id,
            hostname: guard.device.hostname.clone(),
            platform: guard.device.platform,
            form_factor: guard.device.form_factor,
            status: guard.device.status.clone(),
            packages: guard.packages.clone(),
        };
        (url, guard.enrollment_token.clone(), payload)
    };

    let endpoint = format!("{api_url}/api/v1/sync");
    let mut request = state.http.post(&endpoint).json(&payload);
    if let Some(tok) = token {
        request = request.header("x-enrollment-token", tok);
    }

    match request.send().await {
        Ok(resp) if resp.status().is_success() => match resp.json::<SyncResponse>().await {
            Ok(sync_resp) => {
                let mut guard = state.inner.write().await;
                guard.device.enrollment = sync_resp.enrollment;
                guard.device.spec = sync_resp.spec;
                guard.last_sync = Some(sync_resp.synced_at);

                Ok(SyncOutcome {
                    remote_synced: true,
                    enrollment: sync_resp.enrollment,
                    message: "Synced with remote MDM API.".to_owned(),
                    timestamp: sync_resp.synced_at,
                })
            }
            Err(err) => {
                tracing::error!(%err, "failed to parse sync response from remote API");
                Err((
                    StatusCode::BAD_GATEWAY,
                    ProblemDetails::new(
                        "https://openhatos.org/problems/upstream-invalid-response",
                        "Bad Gateway",
                        StatusCode::BAD_GATEWAY.as_u16(),
                        "Remote MDM API returned an unreadable sync response.",
                    ),
                ))
            }
        },
        Ok(resp) => {
            let status = resp.status().as_u16();
            tracing::warn!(status, %endpoint, "remote MDM API rejected sync");
            Err((
                StatusCode::BAD_GATEWAY,
                ProblemDetails::new(
                    "https://openhatos.org/problems/upstream-rejected",
                    "Bad Gateway",
                    StatusCode::BAD_GATEWAY.as_u16(),
                    format!("Remote MDM API returned HTTP {status}."),
                ),
            ))
        }
        Err(err) => {
            tracing::warn!(%err, %endpoint, "failed to reach remote MDM API");
            Err((
                StatusCode::SERVICE_UNAVAILABLE,
                ProblemDetails::new(
                    "https://openhatos.org/problems/upstream-unreachable",
                    "Service Unavailable",
                    StatusCode::SERVICE_UNAVAILABLE.as_u16(),
                    "Remote MDM API is unreachable.",
                ),
            ))
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    #[tokio::test]
    async fn standalone_sync_succeeds_without_remote_api() {
        let state = ServiceState::new(&ServiceConfig::default());
        let app = build_router(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/sync")
                    .body(Body::empty())
                    .expect("build request"),
            )
            .await
            .expect("send request");

        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 64)
            .await
            .expect("read body");
        let outcome: SyncOutcome = serde_json::from_slice(&bytes).expect("parse outcome");
        assert!(!outcome.remote_synced);
        assert_eq!(outcome.enrollment, EnrollmentState::Standalone);
    }

    #[tokio::test]
    async fn enroll_rejects_empty_api_url() {
        let state = ServiceState::new(&ServiceConfig::default());
        let app = build_router(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/enroll")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"api_url":"   ","enrollment_token":null}"#))
                    .expect("build request"),
            )
            .await
            .expect("send request");

        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn packages_endpoint_returns_inventory() {
        let state = ServiceState::new(&ServiceConfig::default());
        let app = build_router(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/v1/packages")
                    .body(Body::empty())
                    .expect("build request"),
            )
            .await
            .expect("send request");

        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 64)
            .await
            .expect("read body");
        let inv: PackageInventory = serde_json::from_slice(&bytes).expect("parse inventory");
        assert_eq!(inv.summary.installed_count, 0);
    }
}
