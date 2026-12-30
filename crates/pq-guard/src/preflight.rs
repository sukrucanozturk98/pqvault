use std::env;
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

/// Runs a fast, local pre-flight host check before unlocking a sensitive vault:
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
                    "{var} is set. PQVault itself makes no internet connections, but verify your host environment."
                ),
            });
        }
    }

    // 4. Running process heuristic scan (`ps`, or `tasklist` on Windows)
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
        if let Ok(meta) = std::fs::metadata(path) {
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
    findings.push(Finding {
        severity: RiskLevel::Low,
        code: "KEY_PERMISSIONS_NOT_CHECKED".into(),
        title: "Who can read the key file was not checked".into(),
        detail: format!(
            "This check is not available on Windows. Look at Properties > Security of '{}'.",
            path.display()
        ),
    });
}

/// Names of running programs, or nothing if they cannot be listed.
fn running_process_names() -> Vec<String> {
    #[cfg(windows)]
    let mut command = {
        // A full path, so a program of the same name in the current folder is never run.
        let root = env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        let mut c = Command::new(Path::new(&root).join("System32").join("tasklist.exe"));
        c.args(["/fo", "csv", "/nh"]);
        c
    };
    #[cfg(not(windows))]
    let mut command = {
        let mut c = Command::new("ps");
        c.args(["-eo", "comm="]);
        c
    };

    let Ok(output) = command.output() else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        // Windows prints `"name.exe","1234",...`; elsewhere the line is the name.
        .map(|line| match line.strip_prefix('"') {
            Some(rest) if cfg!(windows) => rest.split('"').next().unwrap_or(""),
            _ => line.trim(),
        })
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect()
}

fn scan_running_processes(findings: &mut Vec<Finding>) -> usize {
    let names = running_process_names();
    let mut matched: Vec<&str> = Vec::new();

    for name in &names {
        let base = Path::new(name)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(name)
            .to_lowercase();

        for (needle, desc) in WATCHED_PROCESS_NAMES {
            if base.contains(needle) && !matched.contains(needle) {
                matched.push(needle);
                findings.push(Finding {
                    severity: RiskLevel::Medium,
                    code: "HOST_WATCHED_PROCESS".into(),
                    title: format!("Active monitoring/remote tool detected: {needle}"),
                    detail: format!(
                        "{desc} ('{name}'). Close screen-sharing or capture tools before unlocking cold-wallet secrets."
                    ),
                });
            }
        }
    }
    names.len()
}
