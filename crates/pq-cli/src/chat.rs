use std::io::{self, Write};
use std::path::PathBuf;

use pq_crypto::{
    HybridPublicKey, HybridSecretKey, KdfProfile, SuiteId, TargetCredential, UnlockCredential,
    decrypt_file_hybrid_to_dir, decrypt_file_to_dir, decrypt_secret_text,
    encrypt_path_hybrid_to_file, encrypt_path_to_file, encrypt_secret_text_armor,
    generate_hybrid_keypair, inspect_file, migrate_file,
};
use pq_guard::{run_preflight_check, scan_eml_file};
use zeroize::Zeroizing;

use crate::{
    print_email_report, print_inspect_report, print_preflight_report, prompt_new_password,
    prompt_password,
};

/// Deterministic, 100% offline Turkish + English command assistant.
///
/// Zero network requests, zero cloud APIs, zero LLM hallucinations —
/// parses natural intent locally and invokes the audited `pq-crypto` engine.
pub fn run_chat() -> Result<(), Box<dyn std::error::Error>> {
    println!("================================================================");
    println!("  PQVault Yerel Asistan v0.3 (Hybrid PQC + PQGuard Savunma)");
    println!("================================================================");
    println!("Ne yapmak istersin? Dogal dilde yazabilirsin (TR / EN):");
    println!("  - \"anahtar uret\" / \"keygen\"  (X25519 + ML-KEM-768 anahtar cifti)");
    println!("  - \"sifrele ./dosya.pdf\" / \"encrypt ./projem\"");
    println!("  - \"coz ./dosya.pdf.pqv\" / \"decrypt ./dosya.pdf.pqv\"");
    println!("  - \"yukselt ./dosya.pdf.pqv\" / \"migrate ./dosya.pdf.pqv\"");
    println!("  - \"soguk cuzdan sifrele\" / \"soguk cuzdan coz\"");
    println!("  - \"sistem kontrol\" / \"guard check\" (ortam guvenlik taramasi)");
    println!("  - \"mail tara ./supheli.eml\" / \"scan-email ./supheli.eml\"");
    println!("  - \"incele ./dosya.pdf.pqv\" / \"inspect ./dosya.pdf.pqv\"");
    println!("  - \"yardim\" / \"cikis\"");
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
            println!("Gule gule! Tum hassas bellek alanlari temizlendi.");
            break;
        }

        if matches!(lower.as_str(), "yardim" | "yardım" | "help" | "?") {
            println!("Ornek komutlar:");
            println!("  anahtar uret [isim]         -> X25519 + ML-KEM-768 .pqkey/.pqpub uretir");
            println!("  sifrele <dosya_veya_klasor> -> Parola veya .pqpub ile kilitler");
            println!("  coz <dosya.pqv>             -> Dosyayi veya klasoru geri acar");
            println!(
                "  yukselt <dosya.pqv>         -> Eski kasayi RAM'de yeni algoritmaya yukselir"
            );
            println!("  soguk cuzdan sifrele / coz  -> Seed phrase icin zirhli metin");
            println!("  incele <dosya.pqv>          -> Algoritma ve guvenlik durumunu gosterir");
            println!("  cikis");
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
                .unwrap_or_else(|| prompt_line("Taranacak .eml e-posta dosya yolu: "));
            let path = PathBuf::from(strip_quotes(&path_str));
            match scan_eml_file(&path) {
                Ok(report) => print_email_report(&path, &report),
                Err(e) => eprintln!("[Hata] {e}"),
            }
            continue;
        }

        // 1. Keygen intent
        if lower.contains("anahtar") || lower.contains("keygen") || lower.contains("keypair") {
            let prefix = extract_path_arg(input)
                .filter(|s| !s.eq_ignore_ascii_case("uret") && !s.eq_ignore_ascii_case("üret"))
                .unwrap_or_else(|| {
                    let p = prompt_line("Anahtar dosya adi oneki [varsayilan: my_pqc]: ");
                    if p.is_empty() { "my_pqc".into() } else { p }
                });
            let (sk, pk) = generate_hybrid_keypair();
            let sk_path = PathBuf::from(format!("{prefix}.pqkey"));
            let pk_path = PathBuf::from(format!("{prefix}.pqpub"));
            match (
                sk.save_to_file(&sk_path),
                pk.save_to_file(&pk_path),
                pk.fingerprint(),
            ) {
                (Ok(()), Ok(()), Ok(fp)) => {
                    println!("[Basarili] Hibrit Post-Kuantum Anahtar Cifti (X25519 + ML-KEM-768):");
                    println!("  Acik Anahtar (paylasilabilir) : {}", pk_path.display());
                    println!("  Gizli Anahtar (SAKLAYIN)      : {}", sk_path.display());
                    println!("  Anahtar Parmak Izi            : {fp}");
                }
                (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => eprintln!("[Hata] {e}"),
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
                eprintln!("[Hata] {e}");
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
                    eprintln!("[Hata] {e}");
                }
            } else if let Err(e) = handle_chat_secret_encrypt() {
                eprintln!("[Hata] {e}");
            }
            continue;
        }

        // 4. Inspect intent
        if lower.starts_with("incele")
            || lower.starts_with("inspect")
            || lower.starts_with("kontrol")
        {
            let path_str = extract_path_arg(input)
                .unwrap_or_else(|| prompt_line("Incelenecek .pqv dosya yolu: "));
            let path = PathBuf::from(strip_quotes(&path_str));
            match inspect_file(&path) {
                Ok(report) => print_inspect_report(&path, &report),
                Err(e) => eprintln!("[Hata] {e}"),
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
                .unwrap_or_else(|| prompt_line("Cozulecek .pqv dosya yolu: "));
            let path = PathBuf::from(strip_quotes(&path_str));
            let out_dir = PathBuf::from(".");
            match inspect_file(&path) {
                Ok(report) if report.header.suite == SuiteId::X25519MlKem768Aes256Gcm => {
                    let sk_str = prompt_line("Hibrit PQC Gizli Anahtar (.pqkey) yolu: ");
                    match HybridSecretKey::load_from_file(&PathBuf::from(strip_quotes(&sk_str))) {
                        Ok(sk) => match decrypt_file_hybrid_to_dir(&path, &out_dir, &sk) {
                            Ok((kind, restored)) => {
                                println!("[Basarili] Cozuldu ({kind:?}) -> {}", restored.display());
                            }
                            Err(e) => eprintln!("[Hata] {e}"),
                        },
                        Err(e) => eprintln!("[Hata] {e}"),
                    }
                }
                Ok(_) => match prompt_password("Parola: ") {
                    Ok(pass) => match decrypt_file_to_dir(&path, &out_dir, pass.as_bytes()) {
                        Ok((kind, restored)) => {
                            println!("[Basarili] Cozuldu ({kind:?}) -> {}", restored.display());
                        }
                        Err(e) => eprintln!("[Hata] {e}"),
                    },
                    Err(e) => eprintln!("[Hata] {e}"),
                },
                Err(e) => eprintln!("[Hata] {e}"),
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
                .unwrap_or_else(|| prompt_line("Sifrelenecek dosya veya klasor yolu: "));
            let path = PathBuf::from(strip_quotes(&path_str));
            let out_path = PathBuf::from(format!("{}.pqv", path.display()));
            let mode = prompt_line("Mod sec [1 = Parola (Argon2id), 2 = Hibrit PQC (.pqpub)]: ");
            if mode.trim() == "2" {
                let pk_str = prompt_line("Alicinin .pqpub acik anahtar yolu: ");
                match HybridPublicKey::load_from_file(&PathBuf::from(strip_quotes(&pk_str))) {
                    Ok(pk) => match encrypt_path_hybrid_to_file(&path, &out_path, &pk) {
                        Ok(kind) => println!(
                            "[Basarili] Hibrit PQC (X25519 + ML-KEM-768) ile kilitlendi ({kind:?}) -> {}",
                            out_path.display()
                        ),
                        Err(e) => eprintln!("[Hata] {e}"),
                    },
                    Err(e) => eprintln!("[Hata] {e}"),
                }
            } else {
                match prompt_new_password() {
                    Ok(pass) => {
                        println!("Sifreleniyor (Argon2id + AES-256-GCM)...");
                        match encrypt_path_to_file(
                            &path,
                            &out_path,
                            pass.as_bytes(),
                            KdfProfile::Standard,
                        ) {
                            Ok(kind) => {
                                println!(
                                    "[Basarili] Kilitlendi ({kind:?}) -> {}",
                                    out_path.display()
                                );
                            }
                            Err(e) => eprintln!("[Hata] {e}"),
                        }
                    }
                    Err(e) => eprintln!("[Hata] {e}"),
                }
            }
            continue;
        }

        println!("Komutu tam anlayamadim. 'yardim' yazarak ornek komutlari gorebilirsin.");
    }

    Ok(())
}

fn handle_chat_migrate(input: &str) -> Result<(), Box<dyn std::error::Error>> {
    let path_str = extract_path_arg(input)
        .unwrap_or_else(|| prompt_line("Yukseltilecek mevcut .pqv dosya yolu: "));
    let in_path = PathBuf::from(strip_quotes(&path_str));
    let out_path = PathBuf::from(format!("{}.upgraded.pqv", in_path.display()));
    let report = inspect_file(&in_path)?;

    let sk_opt = if report.header.suite == SuiteId::X25519MlKem768Aes256Gcm {
        let sk_str = prompt_line("Mevcut kasayi acacak .pqkey gizli anahtar yolu: ");
        Some(HybridSecretKey::load_from_file(&PathBuf::from(
            strip_quotes(&sk_str),
        ))?)
    } else {
        None
    };
    let pass_opt = if sk_opt.is_none() {
        Some(prompt_password("Mevcut kasa parolasi: ")?)
    } else {
        None
    };

    let target_pk_str = prompt_line(
        "Yeni hedef .pqpub acik anahtar yolu (Parola/Paranoid icin bos birakip Enter'a bas): ",
    );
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
        "[Basarili] RAM icinde yukseltildi: {} -> {} ({})",
        res.from_suite,
        res.to_suite,
        out_path.display()
    );
    Ok(())
}

fn handle_chat_secret_encrypt() -> Result<(), Box<dyn std::error::Error>> {
    println!("Gizli metni / seed phrase'i gir (ekranda gorunmez):");
    let secret = Zeroizing::new(rpassword::prompt_password("Gizli metin: ")?);
    if secret.is_empty() {
        return Err("Gizli metin bos olamaz".into());
    }
    let pass = prompt_new_password()?;
    println!("Sifreleniyor (Argon2id Paranoid 256 MiB + AES-256-GCM)...");
    let armor = encrypt_secret_text_armor(&secret, pass.as_bytes(), KdfProfile::Paranoid)?;
    println!("\nAsagidaki zirhli metni guvenle saklayabilir veya kagida yazdirabilirsin:\n");
    println!("{armor}");
    Ok(())
}

fn handle_chat_secret_decrypt() -> Result<(), Box<dyn std::error::Error>> {
    println!("Zirhli PQVAULT metnini yapistir ve bitince bos bir satirda Enter'a bas:");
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

    let pass = prompt_password("Parola: ")?;
    let decrypted = decrypt_secret_text(armor_buf.as_bytes(), pass.as_bytes())?;
    println!("\n[Cozulen Gizli Metin] (diske yazilmadi, cikista RAM'den silinecek):");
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
