use std::io::{self, Write};
use std::path::PathBuf;

use pq_crypto::{
    HybridPublicKey, HybridSecretKey, KdfProfile, SuiteId, TargetCredential, UnlockCredential,
    decrypt_file_hybrid_to_dir, decrypt_file_to_dir, decrypt_secret_text,
    encrypt_path_hybrid_to_file, encrypt_path_to_file, encrypt_secret_text_armor,
    generate_hybrid_keypair, inspect_file, migrate_file, save_keypair,
};
use pq_guard::{run_preflight_check, scan_eml_file};
use zeroize::Zeroizing;

use crate::{
    print_email_report, print_inspect_report, print_preflight_report, prompt_new_password,
    prompt_password,
};

/// Terminal assistant. Replies in English and also accepts Turkish commands. Matches keywords;
/// makes no network requests.
pub fn run_chat() -> Result<(), Box<dyn std::error::Error>> {
    println!("================================================================");
    println!(
        "  PQVault assistant v{} (experimental)",
        env!("CARGO_PKG_VERSION")
    );
    println!("================================================================");
    println!("What would you like to do? For example:");
    println!("  - \"keygen mykey\"                   (make a key file pair)");
    println!("  - \"encrypt ./report.pdf\"           (lock a file or folder)");
    println!("  - \"decrypt ./report.pdf.pqv\"       (open it again)");
    println!("  - \"migrate ./report.pdf.pqv\"       (switch to a new password or key)");
    println!("  - \"wallet encrypt\" / \"wallet decrypt\" (short secret text)");
    println!("  - \"guard check\"                    (basic check of this computer)");
    println!("  - \"scan-email ./suspicious.eml\"    (basic phishing check)");
    println!("  - \"inspect ./report.pdf.pqv\"       (show how a file is locked)");
    println!("  - \"help\" / \"exit\"  (Turkish commands such as \"sifrele\" also work)");
    println!();

    let stdin = io::stdin();
    let mut line = String::new();

    loop {
        print!("pqvault> ");
        io::stdout().flush()?;
        line.clear();
        if stdin.read_line(&mut line)? == 0 {
            break;
        }
        let input = line.trim();
        if input.is_empty() {
            continue;
        }

        let lower = input.to_lowercase();

        if matches!(lower.as_str(), "cikis" | "çıkış" | "exit" | "quit" | "q") {
            println!("Goodbye!");
            break;
        }

        if matches!(lower.as_str(), "yardim" | "yardım" | "help" | "?") {
            println!("Commands:");
            println!("  keygen [name]             -> make a .pqkey and .pqpub pair");
            println!("  encrypt <file or folder>  -> lock with a password or a .pqpub key");
            println!("  decrypt <file.pqv>        -> open the file or folder again");
            println!("  migrate <file.pqv>        -> switch to a new password or key");
            println!("  wallet encrypt / decrypt  -> lock or open a short secret text");
            println!("  inspect <file.pqv>        -> show how a file is locked");
            println!("  exit");
            continue;
        }

        // Not for commands with a path, such as `encrypt ./lost-keys.txt`.
        if crate::ui::asks_about_lost_access(&lower) && !lower.contains(['.', '/', '\\']) {
            println!("{}", crate::ui::LOST_ACCESS_EN);
            continue;
        }

        // 0. Guard pre-flight host check & offline EML phishing scan
        if lower.contains("sistem")
            || lower.contains("ortam")
            || lower.contains("guard")
            || lower.contains("preflight")
        {
            let report = run_preflight_check(None);
            print_preflight_report(&report);
            continue;
        }

        if lower.contains("mail") || lower.contains("eml") || lower.contains("phishing") {
            let path_str = extract_path_arg(input)
                .filter(|s| !s.eq_ignore_ascii_case("tara"))
                .unwrap_or_else(|| prompt_line("Path of the .eml file to check: "));
            let path = PathBuf::from(strip_quotes(&path_str));
            match scan_eml_file(&path) {
                Ok(report) => print_email_report(&path, &report),
                Err(e) => eprintln!("[Error] {e}"),
            }
            continue;
        }

        // 1. Keygen intent
        if lower.contains("anahtar") || lower.contains("keygen") || lower.contains("keypair") {
            let prefix = extract_path_arg(input)
                .filter(|s| !s.eq_ignore_ascii_case("uret") && !s.eq_ignore_ascii_case("üret"))
                .unwrap_or_else(|| {
                    let p = prompt_line("Name for the key files [default: my_pqc]: ");
                    if p.is_empty() { "my_pqc".into() } else { p }
                });
            let (sk, pk) = generate_hybrid_keypair();
            let sk_path = PathBuf::from(format!("{prefix}.pqkey"));
            let pk_path = PathBuf::from(format!("{prefix}.pqpub"));
            match (save_keypair(&sk, &pk, &sk_path, &pk_path), pk.fingerprint()) {
                (Ok(()), Ok(fp)) => {
                    println!("[Done] New key pair (X25519 + ML-KEM-768):");
                    println!("  Public key (shareable) : {}", pk_path.display());
                    println!("  Secret key (KEEP SAFE) : {}", sk_path.display());
                    println!("  Key fingerprint        : {fp}");
                }
                (Err(e), _) | (_, Err(e)) => eprintln!("[Error] {e}"),
            }
            continue;
        }

        // 2. Migrate / Upgrade intent
        if lower.contains("yukselt")
            || lower.contains("yükselt")
            || lower.contains("migrate")
            || lower.contains("upgrade")
        {
            if let Err(e) = handle_chat_migrate(input) {
                eprintln!("[Error] {e}");
            }
            continue;
        }

        // 3. Cold wallet / secret text intent
        if lower.contains("cuzdan")
            || lower.contains("cüzdan")
            || lower.contains("wallet")
            || lower.contains("seed")
            || lower.contains("secret")
            || lower.contains("metin")
        {
            if lower.contains("coz")
                || lower.contains("çöz")
                || lower.contains("decrypt")
                || lower.contains("ac")
                || lower.contains("aç")
            {
                if let Err(e) = handle_chat_secret_decrypt() {
                    eprintln!("[Error] {e}");
                }
            } else if let Err(e) = handle_chat_secret_encrypt() {
                eprintln!("[Error] {e}");
            }
            continue;
        }

        // 4. Inspect intent
        if lower.starts_with("incele")
            || lower.starts_with("inspect")
            || lower.starts_with("kontrol")
        {
            let path_str = extract_path_arg(input)
                .unwrap_or_else(|| prompt_line("Path of the .pqv file to inspect: "));
            let path = PathBuf::from(strip_quotes(&path_str));
            match inspect_file(&path) {
                Ok(report) => print_inspect_report(&path, &report),
                Err(e) => eprintln!("[Error] {e}"),
            }
            continue;
        }

        // 5. Decrypt file/folder intent
        if lower.contains("coz")
            || lower.contains("çöz")
            || lower.contains("decrypt")
            || lower.starts_with("ac ")
            || lower.starts_with("aç ")
        {
            let path_str = extract_path_arg(input)
                .unwrap_or_else(|| prompt_line("Path of the .pqv file to open: "));
            let path = PathBuf::from(strip_quotes(&path_str));
            let out_dir = PathBuf::from(".");
            match inspect_file(&path) {
                Ok(report) if report.header.suite == SuiteId::X25519MlKem768Aes256Gcm => {
                    let sk_str = prompt_line("Path of your .pqkey file: ");
                    match HybridSecretKey::load_from_file(&PathBuf::from(strip_quotes(&sk_str))) {
                        Ok(sk) => match decrypt_file_hybrid_to_dir(&path, &out_dir, &sk) {
                            Ok((kind, restored)) => {
                                println!("[Done] Opened ({kind:?}) -> {}", restored.display());
                            }
                            Err(e) => eprintln!("[Error] {e}"),
                        },
                        Err(e) => eprintln!("[Error] {e}"),
                    }
                }
                Ok(_) => match prompt_password("Password: ") {
                    Ok(pass) => match decrypt_file_to_dir(&path, &out_dir, pass.as_bytes()) {
                        Ok((kind, restored)) => {
                            println!("[Done] Opened ({kind:?}) -> {}", restored.display());
                        }
                        Err(e) => eprintln!("[Error] {e}"),
                    },
                    Err(e) => eprintln!("[Error] {e}"),
                },
                Err(e) => eprintln!("[Error] {e}"),
            }
            continue;
        }

        // 6. Encrypt file/folder intent
        if lower.contains("sifrele")
            || lower.contains("şifrele")
            || lower.contains("kilitle")
            || lower.contains("encrypt")
        {
            let path_str = extract_path_arg(input)
                .unwrap_or_else(|| prompt_line("Path of the file or folder to lock: "));
            let path = PathBuf::from(strip_quotes(&path_str));
            let out_path = PathBuf::from(format!("{}.pqv", path.display()));
            let mode = prompt_line("Lock with [1 = a password, 2 = a key file (.pqpub)]: ");
            if mode.trim() == "2" {
                let pk_str = prompt_line("Path of the .pqpub file: ");
                match HybridPublicKey::load_from_file(&PathBuf::from(strip_quotes(&pk_str))) {
                    Ok(pk) => match encrypt_path_hybrid_to_file(&path, &out_path, &pk) {
                        Ok(kind) => println!(
                            "[Done] Locked with the key ({kind:?}) -> {}",
                            out_path.display()
                        ),
                        Err(e) => eprintln!("[Error] {e}"),
                    },
                    Err(e) => eprintln!("[Error] {e}"),
                }
            } else {
                match prompt_new_password() {
                    Ok(pass) => {
                        println!("Locking (Argon2id + AES-256-GCM)...");
                        match encrypt_path_to_file(
                            &path,
                            &out_path,
                            pass.as_bytes(),
                            KdfProfile::Standard,
                        ) {
                            Ok(kind) => {
                                println!("[Done] Locked ({kind:?}) -> {}", out_path.display());
                            }
                            Err(e) => eprintln!("[Error] {e}"),
                        }
                    }
                    Err(e) => eprintln!("[Error] {e}"),
                }
            }
            continue;
        }

        println!("I did not understand that. Type 'help' to see the commands.");
    }

    Ok(())
}

fn handle_chat_migrate(input: &str) -> Result<(), Box<dyn std::error::Error>> {
    let path_str = extract_path_arg(input)
        .unwrap_or_else(|| prompt_line("Path of the .pqv file to migrate: "));
    let in_path = PathBuf::from(strip_quotes(&path_str));
    let out_path = PathBuf::from(format!("{}.upgraded.pqv", in_path.display()));
    let report = inspect_file(&in_path)?;

    let sk_opt = if report.header.suite == SuiteId::X25519MlKem768Aes256Gcm {
        let sk_str = prompt_line("Path of the .pqkey file that opens it now: ");
        Some(HybridSecretKey::load_from_file(&PathBuf::from(
            strip_quotes(&sk_str),
        ))?)
    } else {
        None
    };
    let pass_opt = if sk_opt.is_none() {
        Some(prompt_password("Current password: ")?)
    } else {
        None
    };

    let target_pk_str =
        prompt_line("Path of the new .pqpub file (or press Enter to use a new password): ");
    let target_pk = if !target_pk_str.trim().is_empty() {
        Some(HybridPublicKey::load_from_file(&PathBuf::from(
            strip_quotes(&target_pk_str),
        ))?)
    } else {
        None
    };
    let target_pass = if target_pk.is_none() {
        Some(prompt_new_password()?)
    } else {
        None
    };

    let unlock = match (&sk_opt, &pass_opt) {
        (Some(sk), _) => UnlockCredential::HybridSecretKey(sk),
        (None, Some(p)) => UnlockCredential::Password(p.as_bytes()),
        _ => unreachable!(),
    };
    let target = match (&target_pk, &target_pass) {
        (Some(pk), _) => TargetCredential::HybridPublicKey(pk),
        (None, Some(p)) => TargetCredential::Password {
            password: p.as_bytes(),
            profile: KdfProfile::Paranoid,
        },
        _ => unreachable!(),
    };

    let res = migrate_file(&in_path, &out_path, unlock, target, false)?;
    println!(
        "[Done] Migrated: {} -> {} ({})",
        res.from_suite,
        res.to_suite,
        out_path.display()
    );
    Ok(())
}

fn handle_chat_secret_encrypt() -> Result<(), Box<dyn std::error::Error>> {
    println!("Enter the secret text (it is not shown on screen):");
    let secret = Zeroizing::new(rpassword::prompt_password("Secret text: ")?);
    if secret.is_empty() {
        return Err("The secret text cannot be empty".into());
    }
    let pass = prompt_new_password()?;
    println!("Locking (Argon2id 256 MiB + AES-256-GCM)...");
    let armor = encrypt_secret_text_armor(&secret, pass.as_bytes(), KdfProfile::Paranoid)?;
    println!("\nSave or print this locked text:\n");
    println!("{armor}");
    Ok(())
}

fn handle_chat_secret_decrypt() -> Result<(), Box<dyn std::error::Error>> {
    println!("Paste the locked PQVAULT text, then press Enter on an empty line:");
    let mut armor_buf = String::new();
    let stdin = io::stdin();
    loop {
        let mut line = String::new();
        if stdin.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() && !armor_buf.is_empty() {
            break;
        }
        armor_buf.push_str(&line);
        if trimmed == pq_crypto::format::ARMOR_END {
            break;
        }
    }

    let pass = prompt_password("Password: ")?;
    let decrypted = decrypt_secret_text(armor_buf.as_bytes(), pass.as_bytes())?;
    println!("\n[Secret text] (not written to disk):");
    println!("{}", *decrypted);
    println!();
    Ok(())
}

fn extract_path_arg(input: &str) -> Option<String> {
    let mut parts = input.splitn(2, char::is_whitespace);
    let _cmd = parts.next()?;
    let rest = parts.next()?.trim();
    if rest.is_empty() {
        None
    } else {
        Some(rest.to_string())
    }
}

fn strip_quotes(s: &str) -> &str {
    s.trim().trim_matches('"').trim_matches('\'')
}

fn prompt_line(label: &str) -> String {
    print!("{label}");
    let _ = io::stdout().flush();
    let mut s = String::new();
    let _ = io::stdin().read_line(&mut s);
    s.trim().to_string()
}
