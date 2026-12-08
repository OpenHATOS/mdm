use serde::{Deserialize, Serialize};

/// Outcome of a single security configuration assessment check.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    /// Observed value matches the expected CIS/Fedora 45 baseline.
    Pass,
    /// Observed value fails the baseline requirement.
    Fail,
    /// Control could not be verified cleanly or is in a degraded warning state.
    Warn,
    /// Probe unavailable in the current environment (e.g., container or missing sysfs node).
    #[default]
    Unknown,
}

/// Structured result for a single CIS / Fedora 45 Kernel 7.2 security posture check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostureCheckResult {
    /// Stable check identifier (e.g., `uefi.secure_boot`, `selinux.mode`).
    pub id: String,
    /// Human-readable check title.
    pub title: String,
    /// Evaluation status.
    pub status: CheckStatus,
    /// Observed runtime value (or diagnostic message).
    pub observed: String,
    /// Expected secure baseline value.
    pub expected: String,
    /// Whether failure of this check marks the device non-compliant.
    #[serde(default)]
    pub mandatory: bool,
}

/// Aggregated device security posture report covering Secure Boot, `SELinux`, and kernel hardening.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityPostureReport {
    /// True when all mandatory checks pass (or are not configured as failing).
    #[serde(default)]
    pub compliant: bool,
    /// Number of checks in [`CheckStatus::Pass`].
    #[serde(default)]
    pub passed_count: u32,
    /// Number of checks in [`CheckStatus::Fail`].
    #[serde(default)]
    pub failed_count: u32,
    /// Detailed per-check posture results.
    #[serde(default)]
    pub checks: Vec<PostureCheckResult>,
}
