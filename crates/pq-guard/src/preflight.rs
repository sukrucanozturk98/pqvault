use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::{Finding, RiskLevel};

/// Dynamic linker / runtime injection variables commonly abused for userland hooking.
const INJECTION_ENV_VARS: &[&str] = &[
    "LD_PRELOAD",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "NODE_OPTIONS",
    "PYTHONSTARTUP",
];

/// Active screen-recording, remote-control, or packet-capture process names that warrant
/// a warning before unlocking a cold-wallet or high-value vault.
const WATCHED_PROCESS_NAMES: &[(&str, &str)] = &[
    ("screencapture", "Active macOS screen capture tool"),
    ("obs", "Active OBS screen recorder/streamer"),
    ("teamviewer", "Active TeamViewer remote-desktop session"),
    ("anydesk", "Active AnyDesk remote-desktop session"),
    ("rustdesk", "Active RustDesk remote-desktop session"),
    ("tcpdump", "Active packet capture utility"),
    ("wireshark", "Active Wireshark packet analyzer"),
    ("tshark", "Active TShark packet analyzer"),
    ("mitmproxy", "Active MITM proxy tool"),
    ("ngrok", "Active ngrok reverse tunnel"),
];

/// Result of the pre-flight local host security check.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightReport {
    pub risk_level: RiskLevel,
    pub checked_processes: usize,
    pub findings: Vec<Finding>,
}

/// Runs a fast, 100% offline pre-flight host check before unlocking a sensitive vault:
/// 1. Audits secret key (`.pqkey`) file permissions on Unix (must be `0600`).
/// 2. Checks for suspicious dynamic-linker / runtime injection environment variables.
/// 3. Notes active proxy environment variables.
/// 4. Scans running processes for screen capture, remote-control, or sniffing tools.
pub fn run_preflight_check(key_path: Option<&Path>) -> PreflightReport {
    let mut findings = Vec::new();

    // 1. Secret key permission audit
    if let Some(path) = key_path {
        check_key_permissions(path, &mut findings);
    }

    // 2. Injection environment variables
    for var in INJECTION_ENV_VARS {
        if let Ok(val) = env::var(var)
            && !val.trim().is_empty()
        {
            findings.push(Finding {
                severity: RiskLevel::High,
                code: "ENV_INJECTION_VAR".into(),
                title: format!("Suspicious runtime injection variable set: {var}"),
                detail: format!(
                    "{var}='{val}'. Dynamic library/runtime preloading can intercept secrets in memory."
                ),
            });
        }
    }

    // 3. Proxy environment variables (informational)
    for var in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
        if let Ok(val) = env::var(var)
            && !val.trim().is_empty()
        {
            findings.push(Finding {
                severity: RiskLevel::Low,
                code: "ENV_PROXY_ACTIVE".into(),
                title: format!("Outbound proxy configured: {var}"),
                detail: format!(
                    "{var} is set. PQVault itself makes zero network calls, but verify your host environment."
                ),
            });
        }
    }

    // 4. Running process heuristic scan (Unix `ps -eo comm`)
    let checked_processes = scan_running_processes(&mut findings);

    let risk_level = findings
        .iter()
        .map(|f| f.severity)
        .max()
        .unwrap_or(RiskLevel::Clean);

    PreflightReport {
        risk_level,
        checked_processes,
        findings,
    }
}

/// Audits a `.pqkey` file's Unix permissions, flagging group/world readability as `Critical`.
pub fn check_key_permissions(path: &Path, findings: &mut Vec<Finding>) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path) {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                findings.push(Finding {
                    severity: RiskLevel::Critical,
                    code: "KEY_PERMISSIONS_TOO_OPEN".into(),
                    title: "Secret key file permissions are too permissive".into(),
                    detail: format!(
                        "'{}' has permissions {:04o}. Run `chmod 600 {}` so other local users cannot read it.",
                        path.display(),
                        mode,
                        path.display()
                    ),
                });
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, findings);
    }
}

fn scan_running_processes(findings: &mut Vec<Finding>) -> usize {
    #[cfg(unix)]
    {
        let Ok(output) = Command::new("ps").args(["-eo", "comm"]).output() else {
            return 0;
        };
        if !output.status.success() {
            return 0;
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let mut count = 0usize;
        let mut matched: Vec<&str> = Vec::new();

        for line in stdout.lines().skip(1) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            count += 1;
            let base = Path::new(trimmed)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(trimmed)
                .to_lowercase();

            for (needle, desc) in WATCHED_PROCESS_NAMES {
                if (base == *needle || base.contains(needle)) && !matched.contains(needle) {
                    matched.push(needle);
                    findings.push(Finding {
                        severity: RiskLevel::Medium,
                        code: "HOST_WATCHED_PROCESS".into(),
                        title: format!("Active monitoring/remote tool detected: {needle}"),
                        detail: format!(
                            "{desc} ('{trimmed}'). Close screen-sharing or capture tools before unlocking cold-wallet secrets."
                        ),
                    });
                }
            }
        }
        count
    }
    #[cfg(not(unix))]
    {
        let _ = findings;
        0
    }
}
