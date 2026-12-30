use std::collections::HashMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::{Finding, Result, RiskLevel};

const DANGEROUS_EXTENSIONS: &[&str] = &[
    ".exe", ".scr", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".ps1", ".hta", ".lnk", ".iso",
    ".img", ".msi", ".dll", ".docm", ".xlsm", ".pptm", ".jar", ".apk", ".dmg", ".pkg",
];

const URL_SHORTENERS: &[&str] = &[
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
    "is.gd",
];

const BAIT_PHRASES: &[&str] = &[
    "seed phrase",
    "recovery phrase",
    "12-word",
    "24-word",
    "verify your account",
    "account suspended",
    "urgent wire",
    "hesabiniz askiya",
    "hesabınız askıya",
    "sifrenizi dogrulayin",
    "şifrenizi doğrulayın",
];

/// Result of offline `.eml` phishing and spoofing analysis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailScanReport {
    pub from: Option<String>,
    pub reply_to: Option<String>,
    pub return_path: Option<String>,
    pub subject: Option<String>,
    pub risk_score: u8,
    pub risk_level: RiskLevel,
    pub findings: Vec<Finding>,
}

/// Scans an `.eml` file on disk completely offline.
pub fn scan_eml_file(path: &Path) -> Result<EmailScanReport> {
    let raw = fs::read_to_string(path)?;
    Ok(scan_eml_str(&raw))
}

/// Scans raw RFC 5322 `.eml` text completely offline for spoofing, auth failures,
/// dangerous attachments, and suspicious URLs.
pub fn scan_eml_str(raw: &str) -> EmailScanReport {
    let (headers, body) = split_headers_and_body(raw);

    let from = headers.get("from").cloned();
    let reply_to = headers.get("reply-to").cloned();
    let return_path = headers.get("return-path").cloned();
    let subject = headers.get("subject").cloned();

    let mut findings = Vec::new();
    let mut score: u32 = 0;

    // 1. SPF / DKIM / DMARC authentication header checks
    let auth_header = headers
        .get("authentication-results")
        .cloned()
        .unwrap_or_default()
        .to_lowercase();
    let spf_header = headers
        .get("received-spf")
        .cloned()
        .unwrap_or_default()
        .to_lowercase();

    if auth_header.contains("dmarc=fail") {
        score += 35;
        findings.push(Finding {
            severity: RiskLevel::Critical,
            code: "EMAIL_DMARC_FAIL".into(),
            title: "DMARC authentication failed".into(),
            detail: "Sender domain failed DMARC verification — high likelihood of email spoofing."
                .into(),
        });
    }
    if auth_header.contains("dkim=fail") {
        score += 25;
        findings.push(Finding {
            severity: RiskLevel::High,
            code: "EMAIL_DKIM_FAIL".into(),
            title: "DKIM signature failed".into(),
            detail: "Email cryptographic signature is invalid or message was altered in transit."
                .into(),
        });
    }
    if auth_header.contains("spf=fail")
        || auth_header.contains("spf=softfail")
        || spf_header.starts_with("fail")
        || spf_header.starts_with("softfail")
    {
        score += 25;
        findings.push(Finding {
            severity: RiskLevel::High,
            code: "EMAIL_SPF_FAIL".into(),
            title: "SPF check failed".into(),
            detail: "Originating mail server is not authorized to send for this domain.".into(),
        });
    }

    // 2. From vs Reply-To / Return-Path domain mismatch
    let from_domain = from.as_deref().and_then(extract_email_domain);
    let reply_domain = reply_to.as_deref().and_then(extract_email_domain);
    let return_domain = return_path.as_deref().and_then(extract_email_domain);

    if let (Some(fd), Some(rd)) = (&from_domain, &reply_domain)
        && fd != rd
    {
        score += 25;
        findings.push(Finding {
            severity: RiskLevel::High,
            code: "EMAIL_REPLY_TO_MISMATCH".into(),
            title: "From and Reply-To domains do not match".into(),
            detail: format!("From domain is '{fd}', but Reply-To points to '{rd}'."),
        });
    }

    if let (Some(fd), Some(retd)) = (&from_domain, &return_domain)
        && fd != retd
    {
        score += 10;
        findings.push(Finding {
            severity: RiskLevel::Medium,
            code: "EMAIL_RETURN_PATH_MISMATCH".into(),
            title: "From and Return-Path domains differ".into(),
            detail: format!(
                "From domain is '{fd}', while Return-Path is '{retd}' (common in bulk mailers, but also spoofing)."
            ),
        });
    }

    // 3. Punycode / IDN homograph check in sender domain
    if let Some(fd) = &from_domain
        && fd.contains("xn--")
    {
        score += 30;
        findings.push(Finding {
            severity: RiskLevel::High,
            code: "EMAIL_PUNYCODE_SENDER".into(),
            title: "Punycode (IDN) sender domain detected".into(),
            detail: format!(
                "Sender domain '{fd}' uses Punycode, often abused for look-alike homograph domains."
            ),
        });
    }

    // 4. Dangerous attachment filenames (including double extensions like `invoice.pdf.exe`)
    for filename in extract_attachment_filenames(raw) {
        let lower_name = filename.to_lowercase();
        if DANGEROUS_EXTENSIONS
            .iter()
            .any(|ext| lower_name.ends_with(ext))
        {
            score += 40;
            findings.push(Finding {
                severity: RiskLevel::Critical,
                code: "EMAIL_DANGEROUS_ATTACHMENT".into(),
                title: "Executable or script attachment detected".into(),
                detail: format!(
                    "Attachment '{filename}' has a high-risk extension commonly used by infostealers/malware."
                ),
            });
        }
    }

    // 5. Suspicious URL checks in body
    for url in extract_urls(body) {
        let lower_url = url.to_lowercase();
        if let Some(host) = extract_url_host(&lower_url) {
            if host.contains('@') {
                score += 30;
                findings.push(Finding {
                    severity: RiskLevel::High,
                    code: "EMAIL_URL_AT_TRICK".into(),
                    title: "Deceptive '@' credential trick in URL".into(),
                    detail: format!("URL '{url}' contains '@' in authority section."),
                });
            }
            if is_ipv4_host(host) {
                score += 25;
                findings.push(Finding {
                    severity: RiskLevel::High,
                    code: "EMAIL_URL_RAW_IP".into(),
                    title: "Link points directly to a raw IP address".into(),
                    detail: format!("URL '{url}' uses a numeric IP instead of a domain name."),
                });
            }
            if host.contains("xn--") {
                score += 25;
                findings.push(Finding {
                    severity: RiskLevel::High,
                    code: "EMAIL_URL_PUNYCODE".into(),
                    title: "Punycode (homograph) URL detected".into(),
                    detail: format!("URL '{url}' uses an obfuscated Punycode domain."),
                });
            }
            if URL_SHORTENERS
                .iter()
                .any(|s| host == *s || host.ends_with(&format!(".{s}")))
            {
                score += 10;
                findings.push(Finding {
                    severity: RiskLevel::Low,
                    code: "EMAIL_URL_SHORTENER".into(),
                    title: "Shortened URL hides final destination".into(),
                    detail: format!("URL '{url}' uses a link shortener."),
                });
            }
        }
    }

    // 6. High-risk credential / cold-wallet bait keywords (advisory)
    let combined_text =
        format!("{}\n{}", subject.as_deref().unwrap_or_default(), body).to_lowercase();
    for phrase in BAIT_PHRASES {
        if combined_text.contains(phrase) {
            score += 15;
            findings.push(Finding {
                severity: RiskLevel::Medium,
                code: "EMAIL_CREDENTIAL_BAIT".into(),
                title: "Credential or cold-wallet phishing phrase detected".into(),
                detail: format!(
                    "Message contains high-risk bait phrase '{phrase}'. Legitimate services never ask for seed phrases or passwords by email."
                ),
            });
            break;
        }
    }

    let risk_score = score.min(100) as u8;
    let risk_level = if risk_score == 0 {
        RiskLevel::Clean
    } else if risk_score < 20 {
        RiskLevel::Low
    } else if risk_score < 40 {
        RiskLevel::Medium
    } else if risk_score < 70 {
        RiskLevel::High
    } else {
        RiskLevel::Critical
    };

    EmailScanReport {
        from,
        reply_to,
        return_path,
        subject,
        risk_score,
        risk_level,
        findings,
    }
}

fn split_headers_and_body(raw: &str) -> (HashMap<String, String>, &str) {
    let split_pos = raw
        .find("\r\n\r\n")
        .map(|i| (i, i + 4))
        .or_else(|| raw.find("\n\n").map(|i| (i, i + 2)));

    let (header_block, body) = match split_pos {
        Some((h_end, b_start)) => (&raw[..h_end], &raw[b_start..]),
        None => (raw, ""),
    };

    let mut headers: HashMap<String, String> = HashMap::new();
    let mut current_key: Option<String> = None;

    for line in header_block.lines() {
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(ref key) = current_key
                && let Some(val) = headers.get_mut(key)
            {
                val.push(' ');
                val.push_str(line.trim());
            }
        } else if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_lowercase();
            let val = v.trim().to_string();
            headers
                .entry(key.clone())
                .and_modify(|existing| {
                    existing.push_str(" ; ");
                    existing.push_str(&val);
                })
                .or_insert(val);
            current_key = Some(key);
        }
    }

    (headers, body)
}

fn extract_email_domain(header_val: &str) -> Option<String> {
    let at_idx = header_val.rfind('@')?;
    let after = &header_val[at_idx + 1..];
    let domain: String = after
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
        .collect();
    let domain = domain.trim_matches('.').to_lowercase();
    if domain.is_empty() {
        None
    } else {
        Some(domain)
    }
}

fn extract_attachment_filenames(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in raw.lines() {
        // ASCII-only: `to_lowercase` can change byte lengths (e.g. 'İ'), and offsets found
        // here are used to slice the original `line`.
        let lower = line.to_ascii_lowercase();
        for marker in ["filename=", "name="] {
            if let Some(pos) = lower.find(marker) {
                let rest = line[pos + marker.len()..].trim();
                let name = if let Some(stripped) = rest.strip_prefix('"') {
                    stripped.split('"').next().unwrap_or("")
                } else {
                    rest.split([';', ' ', '\t']).next().unwrap_or("")
                };
                if !name.is_empty() && !out.contains(&name.to_string()) {
                    out.push(name.to_string());
                }
            }
        }
    }
    out
}

fn extract_urls(body: &str) -> Vec<String> {
    let mut urls = Vec::new();
    for token in body.split_whitespace() {
        let cleaned = token.trim_matches(|c: char| {
            matches!(
                c,
                '<' | '>' | '"' | '\'' | '(' | ')' | ',' | ';' | '[' | ']'
            )
        });
        if cleaned.starts_with("http://") || cleaned.starts_with("https://") {
            urls.push(cleaned.to_string());
        }
    }
    urls
}

fn extract_url_host(url: &str) -> Option<&str> {
    let without_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = without_scheme.split(['/', '?', '#']).next()?;
    let host = authority.split(':').next()?;
    if host.is_empty() { None } else { Some(host) }
}

fn is_ipv4_host(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok())
}
