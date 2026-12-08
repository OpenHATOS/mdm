//! `OpenHATOS` MDM HTTP Web API (`mdm-api`).
//!
//! Backed by PostgreSQL via `sqlx` (with an in-memory backend for isolated unit tests),
//! serving device fleet and package/security advisory data to the static Nuxt Web UI
//! and processing sync requests from `mdm-serviced`.

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::Utc;
use mdm_core::{
    DeviceId, DeviceRecord, DeviceSpec, DeviceStatus, EnrollmentState, FormFactor,
    PackageInventory, Platform, ProblemDetails, SyncRequest, SyncResponse, validate_hostname,
};
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tower_http::{
    compression::CompressionLayer,
    cors::{AllowOrigin, CorsLayer},
    limit::RequestBodyLimitLayer,
    timeout::TimeoutLayer,
    trace::TraceLayer,
};
use uuid::Uuid;

/// Configuration for the `mdm-api` HTTP server.
#[derive(Debug, Clone)]
pub struct ApiConfig {
    /// Socket address to listen on.
    pub bind_addr: SocketAddr,
    /// PostgreSQL connection URL (e.g., `postgres://mdm:secret@localhost:5432/mdm`).
    pub database_url: Option<String>,
    /// Allowed CORS origins for browser clients (e.g., the static Nuxt UI).
    pub cors_origins: Vec<String>,
    /// Optional shared enrollment token required on `POST /api/v1/sync`.
    pub enrollment_token: Option<String>,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([0, 0, 0, 0], 8080)),
            database_url: None,
            cors_origins: vec!["http://localhost:3000".to_owned()],
            enrollment_token: None,
        }
    }
}

#[derive(Debug, Clone)]
struct StoredDevice {
    record: DeviceRecord,
    packages: Option<PackageInventory>,
}

#[derive(Debug, Clone)]
enum DeviceStore {
    Postgres(PgPool),
    Memory(Arc<RwLock<HashMap<DeviceId, StoredDevice>>>),
}

/// Shared application state passed into Axum handlers.
#[derive(Debug, Clone)]
pub struct AppState {
    store: DeviceStore,
    enrollment_token: Option<String>,
}

impl Default for AppState {
    fn default() -> Self {
        Self::in_memory(None)
    }
}

impl AppState {
    /// Creates an in-memory [`AppState`] suitable for unit tests and local dev without Postgres.
    #[must_use]
    pub fn in_memory(enrollment_token: Option<String>) -> Self {
        Self {
            store: DeviceStore::Memory(Arc::new(RwLock::new(HashMap::new()))),
            enrollment_token,
        }
    }

    /// Connects to PostgreSQL, runs embedded migrations, and returns an [`AppState`].
    ///
    /// # Errors
    ///
    /// Returns [`sqlx::Error`] if connecting or running migrations fails.
    pub async fn connect_postgres(
        database_url: &str,
        enrollment_token: Option<String>,
    ) -> Result<Self, sqlx::Error> {
        let pool = PgPoolOptions::new()
            .max_connections(10)
            .acquire_timeout(Duration::from_secs(5))
            .idle_timeout(Duration::from_secs(300))
            .connect(database_url)
            .await?;

        sqlx::migrate!("./migrations").run(&pool).await?;

        Ok(Self {
            store: DeviceStore::Postgres(pool),
            enrollment_token,
        })
    }
}

/// Response wrapper for `GET /api/v1/devices`.
#[derive(Debug, Serialize, Deserialize)]
pub struct DeviceListResponse {
    /// Registered devices.
    pub devices: Vec<DeviceRecord>,
}

#[derive(Debug, Deserialize)]
struct DevicesQuery {
    #[serde(default)]
    needs_security_patches: bool,
}

#[derive(Debug, Deserialize)]
struct PackagesQuery {
    #[serde(default)]
    security_only: bool,
    search: Option<String>,
}

/// Centralized API error serialized as RFC 9457 Problem Details.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    /// Request validation failed.
    #[error("bad request: {0}")]
    BadRequest(String),

    /// Missing or invalid enrollment token.
    #[error("unauthorized: {0}")]
    Unauthorized(String),

    /// Requested resource was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// Internal database or serialization error (never leaked verbatim to clients).
    #[error("internal server error")]
    Internal,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, problem_type, title, detail) = match self {
            Self::BadRequest(msg) => (
                StatusCode::BAD_REQUEST,
                "https://openhatos.org/problems/bad-request",
                "Bad Request",
                msg,
            ),
            Self::Unauthorized(msg) => (
                StatusCode::UNAUTHORIZED,
                "https://openhatos.org/problems/unauthorized",
                "Unauthorized",
                msg,
            ),
            Self::NotFound(msg) => (
                StatusCode::NOT_FOUND,
                "https://openhatos.org/problems/not-found",
                "Not Found",
                msg,
            ),
            Self::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "https://openhatos.org/problems/internal",
                "Internal Server Error",
                "An unexpected internal error occurred.".to_owned(),
            ),
        };

        let body = ProblemDetails::new(problem_type, title, status.as_u16(), detail);
        (
            status,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/problem+json"),
            )],
            Json(body),
        )
            .into_response()
    }
}

/// Builds the Axum [`Router`] with production middleware layers.
pub fn build_router(state: AppState, cors_origins: &[String]) -> Router {
    let parsed_origins: Vec<HeaderValue> = cors_origins
        .iter()
        .filter_map(|origin| HeaderValue::from_str(origin.trim()).ok())
        .collect();

    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::list(parsed_origins))
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
        .allow_headers([
            header::CONTENT_TYPE,
            header::AUTHORIZATION,
            header::HeaderName::from_static("x-enrollment-token"),
        ]);

    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/api/v1/devices", get(list_devices))
        .route("/api/v1/devices/{id}", get(get_device))
        .route("/api/v1/devices/{id}/packages", get(get_device_packages))
        .route("/api/v1/sync", post(sync_device))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ))
        .layer(RequestBodyLimitLayer::new(16 * 1024 * 1024))
        .layer(cors)
        .layer(CompressionLayer::new())
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

/// Starts the HTTP server with graceful shutdown on `SIGINT` / `SIGTERM`.
///
/// # Errors
///
/// Returns an error if database connection/migration or socket binding fails.
pub async fn serve(config: ApiConfig) -> Result<(), Box<dyn std::error::Error>> {
    let state = if let Some(ref db_url) = config.database_url {
        tracing::info!("connecting to PostgreSQL database");
        AppState::connect_postgres(db_url, config.enrollment_token.clone()).await?
    } else {
        tracing::warn!("DATABASE_URL not set; running with in-memory store");
        AppState::in_memory(config.enrollment_token.clone())
    };

    let app = build_router(state, &config.cors_origins);
    tracing::info!(bind_addr = %config.bind_addr, "starting mdm-api");
    let listener = tokio::net::TcpListener::bind(config.bind_addr).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn healthz() -> &'static str {
    "ok"
}

async fn readyz(State(state): State<AppState>) -> Result<&'static str, ApiError> {
    match &state.store {
        DeviceStore::Postgres(pool) => {
            sqlx::query("SELECT 1").execute(pool).await.map_err(|err| {
                tracing::error!(%err, "readiness probe failed against PostgreSQL");
                ApiError::Internal
            })?;
            Ok("ready")
        }
        DeviceStore::Memory(map) => {
            let _guard = map.read().await;
            Ok("ready")
        }
    }
}

async fn list_devices(
    State(state): State<AppState>,
    Query(query): Query<DevicesQuery>,
) -> Result<Json<DeviceListResponse>, ApiError> {
    let mut devices = match &state.store {
        DeviceStore::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT id, hostname, platform, form_factor, enrollment, spec, status FROM devices",
            )
            .fetch_all(pool)
            .await
            .map_err(|err| {
                tracing::error!(%err, "failed to list devices from PostgreSQL");
                ApiError::Internal
            })?;

            rows.into_iter()
                .map(|row| row_to_device_record(&row))
                .collect::<Result<Vec<_>, _>>()?
        }
        DeviceStore::Memory(map) => {
            let guard = map.read().await;
            guard.values().map(|s| s.record.clone()).collect()
        }
    };

    if query.needs_security_patches {
        devices.retain(|d| d.status.package_summary.security_updates_count > 0);
    }

    // Surface devices with unapplied security patches at the top, ordered by severity & count.
    devices.sort_by(|a, b| {
        b.status
            .package_summary
            .highest_severity
            .cmp(&a.status.package_summary.highest_severity)
            .then_with(|| {
                b.status
                    .package_summary
                    .security_updates_count
                    .cmp(&a.status.package_summary.security_updates_count)
            })
            .then_with(|| a.hostname.cmp(&b.hostname))
    });

    Ok(Json(DeviceListResponse { devices }))
}

async fn get_device(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<DeviceRecord>, ApiError> {
    let device_id = parse_device_id(&id)?;
    let record = match &state.store {
        DeviceStore::Postgres(pool) => {
            let row = sqlx::query(
                "SELECT id, hostname, platform, form_factor, enrollment, spec, status FROM devices WHERE id = $1",
            )
            .bind(device_id.as_uuid())
            .fetch_optional(pool)
            .await
            .map_err(|err| {
                tracing::error!(%err, "failed to fetch device from PostgreSQL");
                ApiError::Internal
            })?;

            match row {
                Some(r) => row_to_device_record(&r)?,
                None => return Err(ApiError::NotFound(format!("device {device_id} not found"))),
            }
        }
        DeviceStore::Memory(map) => {
            let guard = map.read().await;
            guard
                .get(&device_id)
                .map(|s| s.record.clone())
                .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?
        }
    };
    Ok(Json(record))
}

async fn get_device_packages(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<PackagesQuery>,
) -> Result<Json<PackageInventory>, ApiError> {
    let device_id = parse_device_id(&id)?;
    let packages_opt = match &state.store {
        DeviceStore::Postgres(pool) => {
            let row = sqlx::query("SELECT packages FROM devices WHERE id = $1")
                .bind(device_id.as_uuid())
                .fetch_optional(pool)
                .await
                .map_err(|err| {
                    tracing::error!(%err, "failed to fetch packages from PostgreSQL");
                    ApiError::Internal
                })?;

            let Some(row) = row else {
                return Err(ApiError::NotFound(format!("device {device_id} not found")));
            };

            let raw: Option<sqlx::types::Json<PackageInventory>> =
                row.try_get("packages").map_err(|err| {
                    tracing::error!(%err, "failed to decode packages JSONB");
                    ApiError::Internal
                })?;
            raw.map(|j| j.0)
        }
        DeviceStore::Memory(map) => {
            let guard = map.read().await;
            let stored = guard
                .get(&device_id)
                .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;
            stored.packages.clone()
        }
    };

    let mut inv = packages_opt.unwrap_or_else(|| {
        PackageInventory::from_parts(Utc::now(), Vec::new(), Vec::new(), Vec::new())
    });

    if query.security_only {
        inv.installed.clear();
        inv.updates.retain(|u| u.advisory_id.is_some());
    }

    if let Some(ref needle) = query.search {
        let lower = needle.trim().to_ascii_lowercase();
        if !lower.is_empty() {
            inv.installed
                .retain(|p| p.name.to_ascii_lowercase().contains(&lower));
            inv.updates
                .retain(|u| u.name.to_ascii_lowercase().contains(&lower));
            inv.security_advisories.retain(|a| {
                a.id.to_ascii_lowercase().contains(&lower)
                    || a.title.to_ascii_lowercase().contains(&lower)
                    || a.cves
                        .iter()
                        .any(|c| c.to_ascii_lowercase().contains(&lower))
                    || a.packages
                        .iter()
                        .any(|p| p.to_ascii_lowercase().contains(&lower))
            });
        }
    }

    Ok(Json(inv))
}

async fn sync_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SyncRequest>,
) -> Result<Json<SyncResponse>, ApiError> {
    if let Some(expected) = &state.enrollment_token {
        let provided = headers
            .get("x-enrollment-token")
            .and_then(|v| v.to_str().ok());
        if provided != Some(expected.as_str()) {
            return Err(ApiError::Unauthorized(
                "missing or invalid enrollment token".to_owned(),
            ));
        }
    }

    let hostname = validate_hostname(&req.hostname)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?
        .to_owned();

    let mut status = req.status;
    if let Some(ref inv) = req.packages {
        status.package_summary = inv.summary.clone();
        status.compliant = inv.summary.security_updates_count == 0;
    }

    let synced_at = Utc::now();

    let (enrollment, spec) = match &state.store {
        DeviceStore::Postgres(pool) => {
            let platform_json = serialize_enum(&req.platform)?;
            let form_factor_json = serialize_enum(&req.form_factor)?;
            let enrollment_json = serialize_enum(&EnrollmentState::Enrolled)?;
            let default_spec = DeviceSpec::default();

            let row = sqlx::query(
                r"
                INSERT INTO devices (id, hostname, platform, form_factor, enrollment, spec, status, packages, updated_at)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                ON CONFLICT (id) DO UPDATE SET
                    hostname = EXCLUDED.hostname,
                    platform = EXCLUDED.platform,
                    form_factor = EXCLUDED.form_factor,
                    enrollment = EXCLUDED.enrollment,
                    status = EXCLUDED.status,
                    packages = COALESCE(EXCLUDED.packages, devices.packages),
                    updated_at = EXCLUDED.updated_at
                RETURNING enrollment, spec
                ",
            )
            .bind(req.device_id.as_uuid())
            .bind(&hostname)
            .bind(&platform_json)
            .bind(&form_factor_json)
            .bind(&enrollment_json)
            .bind(sqlx::types::Json(&default_spec))
            .bind(sqlx::types::Json(&status))
            .bind(req.packages.as_ref().map(sqlx::types::Json))
            .bind(synced_at)
            .fetch_one(pool)
            .await
            .map_err(|err| {
                tracing::error!(%err, "failed to upsert device in PostgreSQL");
                ApiError::Internal
            })?;

            let enrolled_str: String = row.try_get("enrollment").map_err(|_| ApiError::Internal)?;
            let enrollment: EnrollmentState = deserialize_enum(&enrolled_str)?;
            let spec: sqlx::types::Json<DeviceSpec> =
                row.try_get("spec").map_err(|_| ApiError::Internal)?;
            (enrollment, spec.0)
        }
        DeviceStore::Memory(map) => {
            let mut guard = map.write().await;
            let entry = guard
                .entry(req.device_id)
                .and_modify(|existing| {
                    existing.record.hostname.clone_from(&hostname);
                    existing.record.platform = req.platform;
                    existing.record.form_factor = req.form_factor;
                    existing.record.enrollment = EnrollmentState::Enrolled;
                    existing.record.status = status.clone();
                    if req.packages.is_some() {
                        existing.packages.clone_from(&req.packages);
                    }
                })
                .or_insert_with(|| StoredDevice {
                    record: DeviceRecord {
                        id: req.device_id,
                        hostname,
                        platform: req.platform,
                        form_factor: req.form_factor,
                        enrollment: EnrollmentState::Enrolled,
                        spec: DeviceSpec::default(),
                        status,
                    },
                    packages: req.packages,
                });
            (entry.record.enrollment, entry.record.spec.clone())
        }
    };

    Ok(Json(SyncResponse {
        enrollment,
        spec,
        synced_at,
    }))
}

fn parse_device_id(id: &str) -> Result<DeviceId, ApiError> {
    let uuid = Uuid::parse_str(id)
        .map_err(|_| ApiError::BadRequest(format!("invalid device UUID: {id}")))?;
    Ok(DeviceId::from_uuid(uuid))
}

fn serialize_enum<T: Serialize>(value: &T) -> Result<String, ApiError> {
    serde_json::to_string(value).map_err(|_| ApiError::Internal)
}

fn deserialize_enum<T: for<'de> Deserialize<'de>>(raw: &str) -> Result<T, ApiError> {
    serde_json::from_str(raw).map_err(|_| ApiError::Internal)
}

fn row_to_device_record(row: &sqlx::postgres::PgRow) -> Result<DeviceRecord, ApiError> {
    let id: Uuid = row.try_get("id").map_err(|_| ApiError::Internal)?;
    let hostname: String = row.try_get("hostname").map_err(|_| ApiError::Internal)?;
    let platform_raw: String = row.try_get("platform").map_err(|_| ApiError::Internal)?;
    let form_factor_raw: String = row.try_get("form_factor").map_err(|_| ApiError::Internal)?;
    let enrollment_raw: String = row.try_get("enrollment").map_err(|_| ApiError::Internal)?;
    let spec: sqlx::types::Json<DeviceSpec> =
        row.try_get("spec").map_err(|_| ApiError::Internal)?;
    let status: sqlx::types::Json<DeviceStatus> =
        row.try_get("status").map_err(|_| ApiError::Internal)?;

    let platform: Platform = deserialize_enum(&platform_raw)?;
    let form_factor: FormFactor = deserialize_enum(&form_factor_raw)?;
    let enrollment: EnrollmentState = deserialize_enum(&enrollment_raw)?;

    Ok(DeviceRecord {
        id: DeviceId::from_uuid(id),
        hostname,
        platform,
        form_factor,
        enrollment,
        spec: spec.0,
        status: status.0,
    })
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
    use mdm_core::{
        AdvisorySeverity, AvailableUpdate, InstalledPackage, PackageSummary, SecurityAdvisory,
    };
    use std::collections::BTreeMap;
    use tower::ServiceExt;

    #[tokio::test]
    async fn health_and_ready_endpoints_return_ok() {
        let app = build_router(AppState::default(), &[]);

        for uri in ["/healthz", "/readyz"] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(uri)
                        .body(Body::empty())
                        .expect("build request"),
                )
                .await
                .expect("call router");
            assert_eq!(resp.status(), StatusCode::OK);
        }
    }

    #[tokio::test]
    async fn sync_stores_packages_and_highlights_security_patches() {
        let app = build_router(AppState::default(), &[]);
        let device_id = DeviceId::new();

        let inv = PackageInventory::from_parts(
            Utc::now(),
            vec![InstalledPackage {
                name: "hatos-test-pkg".to_owned(),
                epoch: 0,
                version: "1.0.0".to_owned(),
                release: "1.fc45".to_owned(),
                arch: "noarch".to_owned(),
            }],
            vec![AvailableUpdate {
                name: "hatos-test-pkg".to_owned(),
                current_version: Some("1.0.0-1.fc45".to_owned()),
                available_version: "1.0.1-1.fc45".to_owned(),
                arch: "noarch".to_owned(),
                repository: "hatos-test".to_owned(),
                advisory_id: Some("FEDORA-TEST-2026-0001".to_owned()),
                severity: Some(AdvisorySeverity::Important),
            }],
            vec![SecurityAdvisory {
                id: "FEDORA-TEST-2026-0001".to_owned(),
                title: "Test security fix".to_owned(),
                severity: AdvisorySeverity::Important,
                cves: vec!["CVE-2026-00001".to_owned()],
                packages: vec!["hatos-test-pkg-1.0.1-1.fc45.noarch".to_owned()],
                issued_at: None,
            }],
        );

        let sync_req = SyncRequest {
            device_id,
            hostname: "fedora45-ws-01".to_owned(),
            platform: Platform::Fedora,
            form_factor: FormFactor::Desktop,
            status: DeviceStatus {
                os_version: "Fedora Linux 45 (Workstation Edition)".to_owned(),
                compliant: true,
                last_seen: Utc::now(),
                package_summary: PackageSummary::default(),
                facts: BTreeMap::new(),
            },
            packages: Some(inv),
        };

        let sync_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/sync")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&sync_req).expect("serialize sync request"),
                    ))
                    .expect("build request"),
            )
            .await
            .expect("sync call");
        assert_eq!(sync_resp.status(), StatusCode::OK);

        // Device should be marked non-compliant due to unapplied security advisory.
        let get_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/devices/{device_id}"))
                    .body(Body::empty())
                    .expect("build request"),
            )
            .await
            .expect("get device");
        assert_eq!(get_resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(get_resp.into_body(), 1024 * 64)
            .await
            .expect("read body");
        let rec: DeviceRecord = serde_json::from_slice(&bytes).expect("parse device");
        assert!(!rec.status.compliant);
        assert_eq!(rec.status.package_summary.security_updates_count, 1);

        // Packages endpoint with security_only=true returns the advisory.
        let pkg_resp = app
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/v1/devices/{device_id}/packages?security_only=true"
                    ))
                    .body(Body::empty())
                    .expect("build request"),
            )
            .await
            .expect("get packages");
        assert_eq!(pkg_resp.status(), StatusCode::OK);
        let pkg_bytes = axum::body::to_bytes(pkg_resp.into_body(), 1024 * 64)
            .await
            .expect("read pkg body");
        let parsed: PackageInventory = serde_json::from_slice(&pkg_bytes).expect("parse pkg inv");
        assert_eq!(parsed.installed, Vec::<InstalledPackage>::new());
        assert_eq!(parsed.security_advisories.len(), 1);
        assert_eq!(parsed.security_advisories[0].id, "FEDORA-TEST-2026-0001");
    }

    #[tokio::test]
    async fn sync_rejects_missing_enrollment_token_when_configured() {
        let app = build_router(AppState::in_memory(Some("secret-token".to_owned())), &[]);
        let sync_req = SyncRequest {
            device_id: DeviceId::new(),
            hostname: "fedora45-ws-01".to_owned(),
            platform: Platform::Fedora,
            form_factor: FormFactor::Desktop,
            status: DeviceStatus {
                os_version: "45".to_owned(),
                compliant: true,
                last_seen: Utc::now(),
                package_summary: PackageSummary::default(),
                facts: BTreeMap::new(),
            },
            packages: None,
        };

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/sync")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&sync_req).expect("serialize sync request"),
                    ))
                    .expect("build request"),
            )
            .await
            .expect("sync call");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn invalid_device_id_returns_rfc9457_problem_details() {
        let app = build_router(AppState::default(), &[]);
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/devices/not-a-uuid")
                    .body(Body::empty())
                    .expect("build request"),
            )
            .await
            .expect("call router");

        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE),
            Some(&HeaderValue::from_static("application/problem+json"))
        );
    }
}
