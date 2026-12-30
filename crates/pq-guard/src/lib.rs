//! `pq-guard` — Offline defense layer for PQVault.
//!
//! Provides two experimental, easily evaded checks that make no network requests:
//! 1. **Pre-flight Host & Key Hygiene Check (`preflight`)**: Audits `.pqkey` permissions,
//!    suspicious dynamic-linker injection variables (`DYLD_INSERT_LIBRARIES` / `LD_PRELOAD`),
//!    and active remote-control / screen-capture processes before unlocking sensitive vaults.
//! 2. **Offline `.eml` Phishing Analyzer (`email`)**: Inspects raw email headers, SPF/DKIM/DMARC
//!    authentication results, sender/Reply-To mismatches, punycode spoofing, dangerous attachment
//!    extensions, and suspicious URLs completely offline.

pub mod email;
pub mod preflight;

use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum GuardError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, GuardError>;

/// Severity level assigned to an individual security finding or overall report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    Clean,
    Low,
    Medium,
    High,
    Critical,
}

impl fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // No findings is not proof of safety, so do not call it clean.
            RiskLevel::Clean => write!(f, "NOTHING FOUND"),
            RiskLevel::Low => write!(f, "LOW"),
            RiskLevel::Medium => write!(f, "MEDIUM"),
            RiskLevel::High => write!(f, "HIGH"),
            RiskLevel::Critical => write!(f, "CRITICAL"),
        }
    }
}

/// A single actionable security finding produced by `pq-guard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub severity: RiskLevel,
    pub code: String,
    pub title: String,
    pub detail: String,
}

pub use email::{EmailScanReport, scan_eml_file, scan_eml_str};
pub use preflight::{PreflightReport, run_preflight_check};
