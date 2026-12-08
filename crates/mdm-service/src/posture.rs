use mdm_core::{CheckStatus, PostureCheckResult, SecurityPostureReport};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Read-only probe interface for inspecting UEFI, `SELinux`, and kernel hardening state.
pub trait PostureProbe: Send + Sync {
    /// Reads the raw bytes of the first `SecureBoot-*` EFI variable, if present.
    fn read_secure_boot_efivar(&self) -> Option<Vec<u8>>;

    /// Reads `/sys/kernel/security/lockdown`, if present.
    fn read_kernel_lockdown(&self) -> Option<String>;

    /// Reads `/sys/fs/selinux/enforce`, if present.
    fn read_selinux_enforce(&self) -> Option<String>;

    /// Reads a sysctl key relative to `/proc/sys/` (e.g., `kernel/yama/ptrace_scope`).
    fn read_sysctl(&self, relative_path: &str) -> Option<String>;
}

/// Real read-only system posture probe reading `/sys` and `/proc/sys`.
#[derive(Debug, Default)]
pub struct SystemPostureProbe;

impl PostureProbe for SystemPostureProbe {
    fn read_secure_boot_efivar(&self) -> Option<Vec<u8>> {
        let dir = Path::new("/sys/firmware/efi/efivars");
        let entries = fs::read_dir(dir).ok()?;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if name_str.starts_with("SecureBoot-")
                && let Ok(bytes) = fs::read(entry.path())
            {
                return Some(bytes);
            }
        }
        None
    }

    fn read_kernel_lockdown(&self) -> Option<String> {
        fs::read_to_string("/sys/kernel/security/lockdown").ok()
    }

    fn read_selinux_enforce(&self) -> Option<String> {
        fs::read_to_string("/sys/fs/selinux/enforce").ok()
    }

    fn read_sysctl(&self, relative_path: &str) -> Option<String> {
        let full = Path::new("/proc/sys").join(relative_path);
        fs::read_to_string(full).ok()
    }
}

/// Parses comma-separated mandatory check IDs from `posture.mandatory_checks`.
#[must_use]
pub fn parse_mandatory_checks(policies: &BTreeMap<String, String>) -> Vec<String> {
    policies
        .get("posture.mandatory_checks")
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Collects local security posture using [`SystemPostureProbe`].
#[must_use]
pub fn collect_local_security_posture(mandatory_checks: &[String]) -> SecurityPostureReport {
    evaluate_security_posture(&SystemPostureProbe, mandatory_checks)
}

/// Evaluates UEFI Secure Boot, `SELinux`, and CIS/Kernel 7.2 hardening controls.
#[must_use]
pub fn evaluate_security_posture(
    probe: &dyn PostureProbe,
    mandatory_checks: &[String],
) -> SecurityPostureReport {
    let checks = vec![
        check_secure_boot(probe.read_secure_boot_efivar().as_deref(), mandatory_checks),
        check_lockdown(probe.read_kernel_lockdown().as_deref(), mandatory_checks),
        check_selinux(probe.read_selinux_enforce().as_deref(), mandatory_checks),
        check_sysctl_min(
            "kernel.yama.ptrace_scope",
            "Yama ptrace_scope restricted",
            probe.read_sysctl("kernel/yama/ptrace_scope").as_deref(),
            1,
            ">= 1",
            mandatory_checks,
        ),
        check_sysctl_min(
            "kernel.kptr_restrict",
            "Kernel pointer restriction (kptr_restrict)",
            probe.read_sysctl("kernel/kptr_restrict").as_deref(),
            1,
            ">= 1",
            mandatory_checks,
        ),
        check_sysctl_exact(
            "kernel.dmesg_restrict",
            "Kernel dmesg restriction",
            probe.read_sysctl("kernel/dmesg_restrict").as_deref(),
            "1",
            mandatory_checks,
        ),
        check_sysctl_min(
            "kernel.unprivileged_bpf_disabled",
            "Unprivileged eBPF disabled",
            probe
                .read_sysctl("kernel/unprivileged_bpf_disabled")
                .as_deref(),
            1,
            ">= 1",
            mandatory_checks,
        ),
        check_sysctl_exact(
            "net.ipv4.conf.all.rp_filter",
            "Reverse path filtering (rp_filter)",
            probe.read_sysctl("net/ipv4/conf/all/rp_filter").as_deref(),
            "1",
            mandatory_checks,
        ),
        check_sysctl_exact(
            "net.ipv4.ip_forward",
            "IPv4 forwarding disabled",
            probe.read_sysctl("net/ipv4/ip_forward").as_deref(),
            "0",
            mandatory_checks,
        ),
        check_sysctl_exact(
            "net.ipv4.tcp_syncookies",
            "TCP SYN cookies enabled",
            probe.read_sysctl("net/ipv4/tcp_syncookies").as_deref(),
            "1",
            mandatory_checks,
        ),
    ];

    let passed_count = u32::try_from(
        checks
            .iter()
            .filter(|c| c.status == CheckStatus::Pass)
            .count(),
    )
    .unwrap_or(u32::MAX);
    let failed_count = u32::try_from(
        checks
            .iter()
            .filter(|c| c.status == CheckStatus::Fail)
            .count(),
    )
    .unwrap_or(u32::MAX);
    let compliant = !checks
        .iter()
        .any(|c| c.mandatory && c.status == CheckStatus::Fail);

    SecurityPostureReport {
        compliant,
        passed_count,
        failed_count,
        checks,
    }
}

fn is_mandatory(id: &str, mandatory_checks: &[String]) -> bool {
    mandatory_checks.iter().any(|m| m == id)
}

fn check_secure_boot(
    efivar_bytes: Option<&[u8]>,
    mandatory_checks: &[String],
) -> PostureCheckResult {
    let id = "uefi.secure_boot";
    let (status, observed) = match efivar_bytes {
        Some(bytes) if bytes.len() >= 5 => {
            if bytes[4] == 1 {
                (CheckStatus::Pass, "enabled".to_owned())
            } else {
                (CheckStatus::Fail, "disabled".to_owned())
            }
        }
        Some(_) => (CheckStatus::Unknown, "malformed_efivar".to_owned()),
        None => (CheckStatus::Unknown, "unavailable".to_owned()),
    };
    PostureCheckResult {
        id: id.to_owned(),
        title: "UEFI Secure Boot".to_owned(),
        status,
        observed,
        expected: "enabled".to_owned(),
        mandatory: is_mandatory(id, mandatory_checks),
    }
}

fn check_lockdown(raw: Option<&str>, mandatory_checks: &[String]) -> PostureCheckResult {
    let id = "kernel.lockdown";
    let (status, observed) = raw.map_or_else(
        || (CheckStatus::Unknown, "unavailable".to_owned()),
        |content| {
            let mode = extract_bracketed_token(content).unwrap_or_else(|| content.trim());
            match mode {
                "integrity" | "confidentiality" => (CheckStatus::Pass, mode.to_owned()),
                "none" => (CheckStatus::Fail, "none".to_owned()),
                other => (CheckStatus::Warn, other.to_owned()),
            }
        },
    );
    PostureCheckResult {
        id: id.to_owned(),
        title: "Kernel Lockdown".to_owned(),
        status,
        observed,
        expected: "integrity or confidentiality".to_owned(),
        mandatory: is_mandatory(id, mandatory_checks),
    }
}

fn extract_bracketed_token(raw: &str) -> Option<&str> {
    let start = raw.find('[')?;
    let rest = &raw[start + 1..];
    let end = rest.find(']')?;
    Some(rest[..end].trim())
}

fn check_selinux(raw: Option<&str>, mandatory_checks: &[String]) -> PostureCheckResult {
    let id = "selinux.mode";
    let (status, observed) = raw.map_or_else(
        || (CheckStatus::Fail, "disabled".to_owned()),
        |content| match content.trim() {
            "1" => (CheckStatus::Pass, "enforcing".to_owned()),
            "0" => (CheckStatus::Fail, "permissive".to_owned()),
            other => (CheckStatus::Warn, other.to_owned()),
        },
    );
    PostureCheckResult {
        id: id.to_owned(),
        title: "SELinux Enforcing Mode".to_owned(),
        status,
        observed,
        expected: "enforcing".to_owned(),
        mandatory: is_mandatory(id, mandatory_checks),
    }
}

fn check_sysctl_exact(
    id: &str,
    title: &str,
    raw: Option<&str>,
    expected: &str,
    mandatory_checks: &[String],
) -> PostureCheckResult {
    let (status, observed) = raw.map_or_else(
        || (CheckStatus::Unknown, "unavailable".to_owned()),
        |content| {
            let val = content.trim();
            if val == expected {
                (CheckStatus::Pass, val.to_owned())
            } else {
                (CheckStatus::Fail, val.to_owned())
            }
        },
    );
    PostureCheckResult {
        id: id.to_owned(),
        title: title.to_owned(),
        status,
        observed,
        expected: expected.to_owned(),
        mandatory: is_mandatory(id, mandatory_checks),
    }
}

fn check_sysctl_min(
    id: &str,
    title: &str,
    raw: Option<&str>,
    min_value: u32,
    expected: &str,
    mandatory_checks: &[String],
) -> PostureCheckResult {
    let (status, observed) = raw.map_or_else(
        || (CheckStatus::Unknown, "unavailable".to_owned()),
        |content| {
            let val = content.trim();
            match val.parse::<u32>() {
                Ok(num) if num >= min_value => (CheckStatus::Pass, val.to_owned()),
                Ok(_) => (CheckStatus::Fail, val.to_owned()),
                Err(_) => (CheckStatus::Warn, val.to_owned()),
            }
        },
    );
    PostureCheckResult {
        id: id.to_owned(),
        title: title.to_owned(),
        status,
        observed,
        expected: expected.to_owned(),
        mandatory: is_mandatory(id, mandatory_checks),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockPostureProbe {
        secure_boot: Option<Vec<u8>>,
        lockdown: Option<String>,
        selinux: Option<String>,
        sysctls: BTreeMap<&'static str, &'static str>,
    }

    impl PostureProbe for MockPostureProbe {
        fn read_secure_boot_efivar(&self) -> Option<Vec<u8>> {
            self.secure_boot.clone()
        }

        fn read_kernel_lockdown(&self) -> Option<String> {
            self.lockdown.clone()
        }

        fn read_selinux_enforce(&self) -> Option<String> {
            self.selinux.clone()
        }

        fn read_sysctl(&self, relative_path: &str) -> Option<String> {
            self.sysctls.get(relative_path).map(|s| (*s).to_owned())
        }
    }

    fn baseline_probe() -> MockPostureProbe {
        MockPostureProbe {
            secure_boot: Some(vec![6, 0, 0, 0, 1]),
            lockdown: Some("none [integrity] confidentiality\n".to_owned()),
            selinux: Some("1\n".to_owned()),
            sysctls: BTreeMap::from([
                ("kernel/yama/ptrace_scope", "1\n"),
                ("kernel/kptr_restrict", "2\n"),
                ("kernel/dmesg_restrict", "1\n"),
                ("kernel/unprivileged_bpf_disabled", "1\n"),
                ("net/ipv4/conf/all/rp_filter", "1\n"),
                ("net/ipv4/ip_forward", "0\n"),
                ("net/ipv4/tcp_syncookies", "1\n"),
            ]),
        }
    }

    #[test]
    fn all_passing_posture_is_compliant() {
        let probe = baseline_probe();
        let mandatory = vec![
            "uefi.secure_boot".to_owned(),
            "selinux.mode".to_owned(),
            "kernel.yama.ptrace_scope".to_owned(),
        ];
        let report = evaluate_security_posture(&probe, &mandatory);
        assert!(report.compliant);
        assert_eq!(report.passed_count, 10);
        assert_eq!(report.failed_count, 0);
    }

    #[test]
    fn mandatory_check_failure_marks_non_compliant() {
        let mut probe = baseline_probe();
        probe.secure_boot = Some(vec![6, 0, 0, 0, 0]);
        probe.sysctls.insert("kernel/yama/ptrace_scope", "0");
        let mandatory = vec![
            "uefi.secure_boot".to_owned(),
            "kernel.yama.ptrace_scope".to_owned(),
        ];
        let report = evaluate_security_posture(&probe, &mandatory);
        assert!(!report.compliant);
        assert_eq!(report.failed_count, 2);
    }

    #[test]
    fn non_mandatory_failure_keeps_compliance_true() {
        let mut probe = baseline_probe();
        probe.sysctls.insert("net/ipv4/ip_forward", "1");
        let mandatory = vec!["selinux.mode".to_owned()];
        let report = evaluate_security_posture(&probe, &mandatory);
        assert!(report.compliant);
        assert_eq!(report.failed_count, 1);
    }

    #[test]
    fn parses_mandatory_checks_from_policy_map() {
        let policies = BTreeMap::from([(
            "posture.mandatory_checks".to_owned(),
            "uefi.secure_boot, selinux.mode, kernel.yama.ptrace_scope".to_owned(),
        )]);
        assert_eq!(
            parse_mandatory_checks(&policies),
            vec![
                "uefi.secure_boot",
                "selinux.mode",
                "kernel.yama.ptrace_scope",
            ]
        );
    }
}
