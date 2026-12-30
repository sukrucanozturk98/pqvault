use pq_guard::{RiskLevel, preflight, run_preflight_check, scan_eml_str};

#[test]
fn test_clean_legitimate_email_scores_clean() {
    let eml = "\
From: Alice <alice@example.com>\r\n\
To: Bob <bob@example.org>\r\n\
Reply-To: alice@example.com\r\n\
Return-Path: <alice@example.com>\r\n\
Subject: Weekly project sync\r\n\
Authentication-Results: mx.example.org; spf=pass; dkim=pass; dmarc=pass\r\n\
\r\n\
Hi Bob, see you tomorrow at 10:00.\r\n";

    let report = scan_eml_str(eml);
    assert_eq!(report.risk_level, RiskLevel::Clean);
    // Shown to people: finding nothing is not a verdict.
    assert_eq!(report.risk_level.to_string(), "NOTHING FOUND");
    assert_eq!(report.risk_score, 0);
    assert!(report.findings.is_empty());
}

#[test]
fn test_phishing_email_catches_spoofing_attachment_and_bait() {
    let eml = "\
From: \"Bank Security\" <security@mybank.com>\r\n\
Reply-To: attacker@evil-drop.xyz\r\n\
Return-Path: <bounce@evil-drop.xyz>\r\n\
Subject: URGENT: Account suspended - verify your account now\r\n\
Authentication-Results: mx.example.org; spf=fail; dkim=fail; dmarc=fail\r\n\
Content-Disposition: attachment; filename=\"invoice_2026.pdf.exe\"\r\n\
\r\n\
Please enter your 12-word seed phrase at http://185.203.112.10/login immediately!\r\n";

    let report = scan_eml_str(eml);
    assert_eq!(report.risk_level, RiskLevel::Critical);
    assert!(report.risk_score >= 90);

    let codes: Vec<&str> = report.findings.iter().map(|f| f.code.as_str()).collect();
    assert!(codes.contains(&"EMAIL_DMARC_FAIL"));
    assert!(codes.contains(&"EMAIL_DKIM_FAIL"));
    assert!(codes.contains(&"EMAIL_SPF_FAIL"));
    assert!(codes.contains(&"EMAIL_REPLY_TO_MISMATCH"));
    assert!(codes.contains(&"EMAIL_DANGEROUS_ATTACHMENT"));
    assert!(codes.contains(&"EMAIL_URL_RAW_IP"));
    assert!(codes.contains(&"EMAIL_CREDENTIAL_BAIT"));
}

#[test]
fn test_punycode_homograph_sender_detected() {
    let eml = "\
From: Support <help@xn--pple-43d.com>\r\n\
Subject: Security notice\r\n\
\r\n\
Check https://xn--pple-43d.com/reset\r\n";

    let report = scan_eml_str(eml);
    assert!(report.risk_level >= RiskLevel::High);
    let codes: Vec<&str> = report.findings.iter().map(|f| f.code.as_str()).collect();
    assert!(codes.contains(&"EMAIL_PUNYCODE_SENDER"));
    assert!(codes.contains(&"EMAIL_URL_PUNYCODE"));
}

#[test]
fn test_preflight_runs_and_audits_key_permissions() {
    let report = run_preflight_check(None);
    // On Unix hosts, `ps` should scan at least 1 running process.
    #[cfg(unix)]
    assert!(report.checked_processes > 0);

    #[cfg(unix)]
    {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        let tmp_dir = std::env::temp_dir().join("pqguard_perm_test");
        let _ = fs::create_dir_all(&tmp_dir);
        let key_file = tmp_dir.join("test.pqkey");
        fs::write(&key_file, b"dummy").unwrap();

        // 0644 (world-readable) must be flagged Critical
        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o644)).unwrap();
        let mut findings = Vec::new();
        preflight::check_key_permissions(&key_file, &mut findings);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, RiskLevel::Critical);
        assert_eq!(findings[0].code, "KEY_PERMISSIONS_TOO_OPEN");

        // 0600 (owner-only) must produce zero findings
        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600)).unwrap();
        let mut clean_findings = Vec::new();
        preflight::check_key_permissions(&key_file, &mut clean_findings);
        assert!(clean_findings.is_empty());

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}

#[test]
fn test_attachment_after_length_changing_unicode_is_detected() {
    // 'İ' grows from 2 to 3 bytes when lowercased, 'ẞ' shrinks from 3 to 2.
    for prefix in ["İ", "İİİİİ", "İİİİİİİİİİİİİİİİ", "ẞẞẞẞẞ", "Ⱥ"]
    {
        for tail in ["filename=a.exe", "FileName=\"a.exe\"; size=1", "filename="] {
            let eml = format!("From: a@example.com\r\n\r\n{prefix} {tail}");
            let report = scan_eml_str(&eml);
            let flagged = report
                .findings
                .iter()
                .any(|f| f.code == "EMAIL_DANGEROUS_ATTACHMENT");
            assert_eq!(flagged, tail.contains(".exe"), "input: {eml:?}");
        }
    }
}
