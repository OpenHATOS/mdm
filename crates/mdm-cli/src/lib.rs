//! `OpenHATOS` MDM command-line interface (`mdm`).
//!
//! Communicates with the local `mdm-serviced` daemon over IPC.

use clap::{Parser, Subcommand};
use mdm_ipc::{
    DEFAULT_SERVICE_URL, EnrollRequest, LocalServiceClient, Oo7SecretServiceStore, UnenrollRequest,
    UserSecretStore as _,
};
use std::fmt::Write as _;

/// Command-line interface for managing a device via the local `OpenHATOS` MDM service.
#[derive(Debug, Parser)]
#[command(name = "mdm", version, about = "OpenHATOS MDM CLI")]
pub struct Cli {
    /// Base URL of the local `mdm-serviced` IPC endpoint.
    #[arg(long, env = "MDM_SERVICE_URL", default_value = DEFAULT_SERVICE_URL)]
    pub service_url: String,

    /// Emit machine-readable JSON to stdout.
    #[arg(long, global = true)]
    pub json: bool,

    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Command,
}

/// Available CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Display local device, enrollment, and security patch status.
    Status,
    /// Display installed packages, available updates, and unapplied security advisories.
    Packages {
        /// Show only unapplied security advisories and security-related updates.
        #[arg(long)]
        security_only: bool,
    },
    /// Display installed Flatpak applications, remotes, and available updates.
    Flatpaks,
    /// Display hardware firmware inventory, pending LVFS updates, and HSI level.
    Firmware,
    /// Configure the local service to enroll with a remote `mdm-api` server using an enrollment code or `--api-url`.
    Enroll {
        /// Compact enrollment code (`mdm-enroll:...`) generated from the admin console.
        #[arg(value_name = "CODE")]
        code: Option<String>,
        /// Base URL of the remote `mdm-api` server.
        #[arg(long)]
        api_url: Option<String>,
    },
    /// Trigger an immediate sync with the configured remote `mdm-api` server.
    Sync,
    /// Unenroll this device using a server-issued, time-bound token.
    Unenroll {
        /// Single-use unenrollment token issued by `mdm-api`.
        #[arg(long, env = "MDM_UNENROLL_TOKEN")]
        token: String,
    },
    /// Inspect RFC-0002 security checks and catalogs.
    Checks {
        /// Checks subcommand.
        #[command(subcommand)]
        action: ChecksAction,
    },
}

/// Subcommands under `mdm checks`.
#[derive(Debug, Subcommand)]
pub enum ChecksAction {
    /// Print the agent's registered check catalog as JSON.
    Catalog,
}

/// Errors produced by CLI execution.
#[derive(Debug, thiserror::Error)]
pub enum CliError {
    /// Local service IPC call failed.
    #[error(transparent)]
    Ipc(#[from] mdm_ipc::IpcError),

    /// Invalid enrollment code or arguments.
    #[error("{0}")]
    InvalidArgs(String),

    /// Failed to serialize JSON output.
    #[error("failed to format JSON output: {0}")]
    Json(#[from] serde_json::Error),
}

/// Executes a parsed [`Cli`] command and returns formatted output for stdout.
///
/// # Errors
///
/// Returns [`CliError`] if the local service is unreachable or returns an error.
pub async fn run(cli: Cli) -> Result<String, CliError> {
    let client = LocalServiceClient::new(cli.service_url)?;

    match cli.command {
        Command::Status => {
            let status = client.status().await?;
            if cli.json {
                Ok(serde_json::to_string_pretty(&status)?)
            } else {
                Ok(format_status_output(&status))
            }
        }
        Command::Packages { security_only } => {
            let inv = client.packages(security_only).await?;
            if cli.json {
                Ok(serde_json::to_string_pretty(&inv)?)
            } else {
                Ok(format_packages_output(&inv))
            }
        }
        Command::Flatpaks => {
            let inv = client.flatpaks().await?;
            if cli.json {
                Ok(serde_json::to_string_pretty(&inv)?)
            } else {
                Ok(format_flatpaks_output(&inv))
            }
        }
        Command::Firmware => {
            let inv = client.firmware().await?;
            if cli.json {
                Ok(serde_json::to_string_pretty(&inv)?)
            } else {
                Ok(format_firmware_output(&inv))
            }
        }
        Command::Enroll { code, api_url } => {
            let (resolved_url, enrollment_token) = if let Some(raw_code) = code {
                let bundle = mdm_core::EnrollmentCodeBundle::decode_compact(&raw_code)
                    .map_err(CliError::InvalidArgs)?;
                (bundle.api_url, Some(bundle.token))
            } else {
                let url = api_url.ok_or_else(|| {
                    CliError::InvalidArgs(
                        "provide either a compact enrollment <code> or --api-url <URL>".to_owned(),
                    )
                })?;
                // Read optional enrollment token from env or oo7 Secret Service rather than CLI args
                // to avoid leaking secrets in process listings.
                let tok = std::env::var("MDM_ENROLLMENT_TOKEN").ok().or_else(|| {
                    Oo7SecretServiceStore
                        .get_secret("enrollment_token")
                        .ok()
                        .flatten()
                });
                (url, tok)
            };
            let status = client
                .enroll(&EnrollRequest {
                    api_url: resolved_url,
                    enrollment_token,
                })
                .await?;
            if cli.json {
                Ok(serde_json::to_string_pretty(&status)?)
            } else {
                Ok(format!(
                    "Configured remote API: {}\nEnrollment: {:?}",
                    status.api_url.as_deref().unwrap_or("(none)"),
                    status.device.enrollment,
                ))
            }
        }
        Command::Sync => {
            let outcome = client.sync().await?;
            if cli.json {
                Ok(serde_json::to_string_pretty(&outcome)?)
            } else {
                Ok(format!(
                    "Synced: {} ({:?}) - {}",
                    outcome.remote_synced, outcome.enrollment, outcome.message
                ))
            }
        }
        Command::Unenroll { token } => {
            let outcome = client.unenroll(&UnenrollRequest { token }).await?;
            if cli.json {
                Ok(serde_json::to_string_pretty(&outcome)?)
            } else {
                Ok(format!(
                    "Unenrolled: {} ({:?}) - {}",
                    outcome.unenrolled, outcome.enrollment, outcome.message
                ))
            }
        }
        Command::Checks { action } => match action {
            ChecksAction::Catalog => {
                let catalog = client.checks_catalog().await?;
                Ok(serde_json::to_string_pretty(&catalog)?)
            }
        },
    }
}

fn format_packages_output(inv: &mdm_core::PackageInventory) -> String {
    let mut out = format!(
        "Installed: {} | Updates: {} | Unapplied Security Advisories: {}\n",
        inv.summary.installed_count,
        inv.summary.updates_available_count,
        inv.summary.security_updates_count,
    );
    if !inv.security_advisories.is_empty() {
        out.push_str("\nUNAPPLIED SECURITY ADVISORIES:\n");
        for adv in &inv.security_advisories {
            let cves = if adv.cves.is_empty() {
                "-".to_owned()
            } else {
                adv.cves.join(", ")
            };
            let _ = writeln!(
                out,
                "  [{}] {} ({cves}) - {}",
                adv.severity.to_string().to_uppercase(),
                adv.id,
                adv.title
            );
        }
    }
    if !inv.updates.is_empty() {
        out.push_str("\nAVAILABLE UPDATES:\n");
        for upd in &inv.updates {
            let cur = upd.current_version.as_deref().unwrap_or("?");
            let sec = upd
                .advisory_id
                .as_deref()
                .map_or_else(String::new, |id| format!(" [SECURITY: {id}]"));
            let _ = writeln!(
                out,
                "  {}.{}: {cur} -> {} ({}){sec}",
                upd.name, upd.arch, upd.available_version, upd.repository
            );
        }
    }
    out.trim_end().to_owned()
}

fn format_status_output(status: &mdm_ipc::LocalServiceStatus) -> String {
    let api = status.api_url.as_deref().unwrap_or("(standalone)");
    let pkg = &status.device.status.package_summary;
    let mut out = format!(
        "Device:           {} ({})\nPlatform:         {}\nOS Version:       {}\nEnrollment:       {:?}\nAPI URL:          {api}\nCompliant:        {}\nReboot Required:  {}\nInstalled Pkgs:   {}\nUpdates Avail:    {}\nSecurity Patches: {}",
        status.device.hostname,
        status.device.id,
        status.device.platform,
        status.device.status.os_version,
        status.device.enrollment,
        status.device.status.compliant,
        status.device.status.reboot_required,
        pkg.installed_count,
        pkg.updates_available_count,
        pkg.security_updates_count,
    );
    let facts = &status.device.status.facts;
    if let Some(model) = facts.get("hardware.model") {
        use std::fmt::Write as _;
        let vendor = facts.get("hardware.vendor").map_or("", String::as_str);
        let _ = write!(out, "\nHardware:         {vendor} {model}");
    }
    if let Some(failed) = facts.get("systemd.failed_units") {
        use std::fmt::Write as _;
        let _ = write!(out, "\nFailed Units:     {failed}");
    }
    out
}

fn format_firmware_output(inv: &mdm_core::FirmwareInventory) -> String {
    let hsi = inv.summary.hsi_level.as_deref().unwrap_or("unknown");
    let mut out = format!(
        "HSI Level: {} | Devices: {} | Pending Updates: {} (Security: {})\n",
        hsi,
        inv.summary.device_count,
        inv.summary.pending_updates,
        inv.summary.pending_security_updates,
    );
    for dev in &inv.devices {
        let avail = dev.available_version.as_deref().unwrap_or("-");
        let sec = if dev.security_update {
            " [SECURITY]"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "  {} ({}): {} -> {}{sec}",
            dev.name, dev.vendor, dev.current_version, avail
        );
    }
    out.trim_end().to_owned()
}

fn format_flatpaks_output(inv: &mdm_core::FlatpakInventory) -> String {
    let mut out = format!(
        "Flatpak Apps: {} | Remotes: {} | Updates: {}\n",
        inv.summary.installed_count, inv.summary.remotes_count, inv.summary.updates_available_count,
    );
    for app in &inv.apps {
        let _ = writeln!(
            out,
            "  {} ({}) {} [{}]",
            app.app_id, app.version, app.origin, app.branch
        );
    }
    out.trim_end().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_status_with_json_flag() {
        let cli = Cli::try_parse_from(["mdm", "status", "--json"]).expect("parse cli");
        assert!(cli.json);
        assert_eq!(cli.service_url, DEFAULT_SERVICE_URL);
        assert!(matches!(cli.command, Command::Status));
    }

    #[test]
    fn parses_packages_security_only() {
        let cli =
            Cli::try_parse_from(["mdm", "packages", "--security-only"]).expect("parse packages");
        match cli.command {
            Command::Packages { security_only } => assert!(security_only),
            _ => panic!("expected packages command"),
        }
    }

    #[test]
    fn parses_enroll_subcommand() {
        let cli = Cli::try_parse_from(["mdm", "enroll", "--api-url", "https://mdm.example.com"])
            .expect("parse enroll");
        match cli.command {
            Command::Enroll { api_url, .. } => {
                assert_eq!(api_url.as_deref(), Some("https://mdm.example.com"));
            }
            _ => panic!("expected enroll command"),
        }
    }

    #[test]
    fn parses_unenroll_subcommand() {
        let cli =
            Cli::try_parse_from(["mdm", "unenroll", "--token", "tok-123"]).expect("parse unenroll");
        match cli.command {
            Command::Unenroll { token } => assert_eq!(token, "tok-123"),
            _ => panic!("expected unenroll command"),
        }
    }
}
