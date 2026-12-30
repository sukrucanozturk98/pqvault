mod chat;
mod ui;

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use pq_crypto::{
    EncryptOptions, HybridPublicKey, HybridSecretKey, InspectReport, KdfProfile, RestoreOptions,
    SuiteId, TargetCredential, UnlockCredential, decrypt_file_hybrid_to_dir_with,
    decrypt_file_to_dir_with, decrypt_secret_text, decrypt_secret_text_hybrid,
    encrypt_path_hybrid_to_file_with, encrypt_path_to_file_with, encrypt_secret_text_armor,
    encrypt_secret_text_hybrid_armor, ensure_path_is_free, generate_hybrid_keypair, inspect_file,
    migrate_file_with, save_keypair, write_output_file,
};
use pq_guard::{EmailScanReport, PreflightReport, run_preflight_check, scan_eml_file};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "pqvault",
    version,
    about = "Experimental file encryption with a password or post-quantum keys (X25519 + ML-KEM-768). Not independently audited."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a hybrid Post-Quantum keypair (X25519 + ML-KEM-768, NIST FIPS 203)
    Keygen {
        /// Output path prefix (creates `<prefix>.pqkey` and `<prefix>.pqpub`)
        #[arg(short, long, default_value = "pqvault")]
        output: PathBuf,
    },

    /// Encrypt a file or an entire project directory into a `.pqv` vault
    Encrypt {
        /// File or directory path to encrypt
        input: PathBuf,
        /// Optional output `.pqv` path (defaults to `<input>.pqv`)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Encrypt with a recipient's `.pqpub` hybrid Post-Quantum public key
        #[arg(short, long)]
        recipient: Option<PathBuf>,
        /// Use Paranoid Argon2id profile (256 MiB RAM, 4 iterations) for password mode
        #[arg(long)]
        paranoid: bool,
        /// Replace the output file if it already exists
        #[arg(long)]
        force: bool,
        /// Pack what symbolic links inside a folder point to, instead of stopping
        #[arg(long)]
        follow_symlinks: bool,
    },

    /// Decrypt a `.pqv` file back into its original file or directory
    Decrypt {
        /// Path to the `.pqv` (or ASCII-armored) file
        input: PathBuf,
        /// Output directory where the original file/folder will be restored
        #[arg(short, long, default_value = ".")]
        output_dir: PathBuf,
        /// Path to your `.pqkey` hybrid Post-Quantum secret key (for hybrid vaults)
        #[arg(short, long)]
        identity: Option<PathBuf>,
        /// Replace an existing file (existing folders are never replaced)
        #[arg(long)]
        force: bool,
        /// Allow restoring an item whose name starts with a dot, such as `.env`
        #[arg(long)]
        allow_hidden: bool,
        /// Restore a folder larger than 4 GiB or 500,000 entries (only for vaults you trust)
        #[arg(long)]
        allow_large: bool,
    },

    /// Encrypt a cold-wallet seed phrase or secret note into printable ASCII Armor
    SecretEncrypt {
        /// Optional file path to save the armored text (prints to stdout if omitted)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Encrypt to a `.pqpub` hybrid Post-Quantum public key instead of a password
        #[arg(short, long)]
        recipient: Option<PathBuf>,
        /// Use Standard (64 MiB) instead of default Paranoid (256 MiB) in password mode
        #[arg(long)]
        standard: bool,
        /// Replace the output file if it already exists
        #[arg(long)]
        force: bool,
    },

    /// Decrypt a cold-wallet ASCII-armored secret (prints it, does not write it to disk)
    SecretDecrypt {
        /// Optional path to an armored file (reads from stdin if omitted)
        input: Option<PathBuf>,
        /// Path to your `.pqkey` hybrid Post-Quantum secret key (if encrypted with a public key)
        #[arg(short, long)]
        identity: Option<PathBuf>,
    },

    /// Crypto-agile in-RAM upgrade: re-encrypt an existing vault to a new suite or key
    Migrate {
        /// Existing `.pqv` (or armored) file to upgrade
        input: PathBuf,
        /// Output path for the upgraded `.pqv` file
        #[arg(short, long)]
        output: PathBuf,
        /// Secret key `.pqkey` to unlock the source vault (omit if source uses a password)
        #[arg(long)]
        from_identity: Option<PathBuf>,
        /// Upgrade to hybrid Post-Quantum public key (`.pqpub`); omit to re-encrypt with a new password
        #[arg(long)]
        to_recipient: Option<PathBuf>,
        /// Use Paranoid Argon2id (256 MiB) when migrating to password mode
        #[arg(long)]
        to_paranoid: bool,
        /// Output the migrated vault as printable ASCII Armor
        #[arg(long)]
        armor: bool,
        /// Replace the output file if it already exists
        #[arg(long)]
        force: bool,
    },

    /// Inspect a `.pqv` file header, cipher suite, and security status without decrypting
    Inspect {
        /// Path to the `.pqv` or ASCII-armored file
        input: PathBuf,
    },

    /// Experimental host and `.eml` email checks. Finding nothing does not mean you are safe
    Guard {
        #[command(subcommand)]
        action: GuardCommands,
    },

    /// Start the simple assistant in the terminal (also accepts Turkish commands)
    Chat,

    /// Open the drag-and-drop web page on this computer (127.0.0.1 only)
    Ui {
        /// Localhost port to bind (defaults to 7878)
        #[arg(short, long, default_value_t = 7878)]
        port: u16,
        /// Let a local Ollama model answer chat messages the built-in router does not
        /// understand. Those messages leave PQVault, so this is off by default.
        #[arg(long)]
        ollama: bool,
    },
}

#[derive(Subcommand)]
enum GuardCommands {
    /// Run a pre-flight host security check (key permissions, injection env vars, watched processes)
    Check {
        /// Optional `.pqkey` file to audit for strict `0600` permissions
        #[arg(short, long)]
        key: Option<PathBuf>,
    },

    /// Analyze a raw `.eml` email file offline for spoofing, SPF/DKIM/DMARC fails, and dangerous attachments
    ScanEmail {
        /// Path to the `.eml` file to inspect
        input: PathBuf,
    },
}

pub fn prompt_password(prompt: &str) -> io::Result<Zeroizing<String>> {
    let pass = rpassword::prompt_password(prompt)?;
    Ok(Zeroizing::new(pass))
}

pub fn prompt_new_password() -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    let p1 = prompt_password("New password: ")?;
    if p1.len() < 8 {
        return Err("The password must be at least 8 characters".into());
    }
    let p2 = prompt_password("Confirm password: ")?;
    if *p1 != *p2 {
        return Err("The passwords do not match".into());
    }
    Ok(p1)
}

pub fn print_inspect_report(path: &Path, report: &InspectReport) {
    println!("=== PQVault Inspect: {} ===", path.display());
    println!("  Format Version : v{}", report.header.version);
    println!("  Cipher Suite   : {}", report.header.suite);
    println!(
        "  Description    : {}",
        report.header.suite.human_description()
    );
    println!("  Security Status: {}", report.header.suite.status());
    println!("  Payload Kind   : {:?}", report.header.payload_kind);
    if let Some(kdf) = &report.header.kdf {
        println!(
            "  Argon2id Params: {} MiB RAM, {} iterations, {} lane(s)",
            kdf.m_cost_kib / 1024,
            kdf.t_cost,
            kdf.p_cost
        );
    }
    if let Some(hybrid) = &report.header.hybrid {
        println!(
            "  Recipient Key  : {} (X25519 + ML-KEM-768)",
            hybrid.recipient_fingerprint
        );
    }
    println!("  Total Size     : {} bytes", report.total_bytes);
    println!("  Ciphertext Size: {} bytes", report.ciphertext_bytes);
    println!("  Envelope SHA256: {}", report.envelope_sha256);
}

pub fn print_preflight_report(report: &PreflightReport) {
    println!("=== PQGuard Pre-Flight Host Check ===");
    println!("  Overall Risk      : {}", report.risk_level);
    println!("  Processes Scanned : {}", report.checked_processes);
    if report.checked_processes == 0 {
        println!(
            "  Warning           : Running programs could not be listed, so they were not checked."
        );
    }
    if report.findings.is_empty() {
        println!("  Result            : No obvious local interception risks detected.");
    } else {
        println!("  Findings ({}):", report.findings.len());
        for f in &report.findings {
            println!("    - [{}] {} ({})", f.severity, f.title, f.code);
            println!("      {}", f.detail);
        }
    }
}

pub fn print_email_report(path: &Path, report: &EmailScanReport) {
    println!("=== PQGuard Offline Email Scan: {} ===", path.display());
    if let Some(from) = &report.from {
        println!("  From       : {from}");
    }
    if let Some(reply_to) = &report.reply_to {
        println!("  Reply-To   : {reply_to}");
    }
    if let Some(subject) = &report.subject {
        println!("  Subject    : {subject}");
    }
    println!(
        "  Risk Score : {}/100 ({})",
        report.risk_score, report.risk_level
    );
    if report.findings.is_empty() {
        println!(
            "  Result     : No known signs found. This basic check misses many phishing emails."
        );
    } else {
        println!("  Findings ({}):", report.findings.len());
        for f in &report.findings {
            println!("    - [{}] {} ({})", f.severity, f.title, f.code);
            println!("      {}", f.detail);
        }
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Keygen { output } => {
            let (sk, pk) = generate_hybrid_keypair();
            let sk_path = PathBuf::from(format!("{}.pqkey", output.display()));
            let pk_path = PathBuf::from(format!("{}.pqpub", output.display()));
            save_keypair(&sk, &pk, &sk_path, &pk_path)?;
            let fp = pk.fingerprint()?;
            println!("Generated Hybrid Post-Quantum Keypair (X25519 + ML-KEM-768):");
            println!("  Public Key  (shareable) : {}", pk_path.display());
            println!("  Secret Key  (KEEP SAFE) : {} (0600)", sk_path.display());
            println!("  Key Fingerprint         : {fp}");
        }

        Commands::Encrypt {
            input,
            output,
            recipient,
            paranoid,
            force,
            follow_symlinks,
        } => {
            let out_path =
                output.unwrap_or_else(|| PathBuf::from(format!("{}.pqv", input.display())));
            if !force {
                ensure_path_is_free(&out_path)?;
            }
            let options = EncryptOptions {
                overwrite: force,
                follow_symlinks,
            };
            if let Some(pk_path) = recipient {
                let pk = HybridPublicKey::load_from_file(&pk_path)?;
                let fp = pk.fingerprint()?;
                println!(
                    "Encrypting '{}' with Hybrid PQC (X25519 + ML-KEM-768, recipient {fp})...",
                    input.display()
                );
                let kind = encrypt_path_hybrid_to_file_with(&input, &out_path, &pk, options)?;
                println!("Encrypted ({kind:?}) -> {}", out_path.display());
            } else {
                let profile = if paranoid {
                    KdfProfile::Paranoid
                } else {
                    KdfProfile::Standard
                };
                let pass = prompt_new_password()?;
                println!("Encrypting '{}' ({:?})...", input.display(), profile);
                let kind = encrypt_path_to_file_with(
                    &input,
                    &out_path,
                    pass.as_bytes(),
                    profile,
                    options,
                )?;
                println!("Encrypted ({kind:?}) -> {}", out_path.display());
            }
        }

        Commands::Decrypt {
            input,
            output_dir,
            identity,
            force,
            allow_hidden,
            allow_large,
        } => {
            let options = RestoreOptions {
                overwrite: force,
                allow_hidden,
                allow_large,
            };
            let report = inspect_file(&input)?;
            match report.header.suite {
                SuiteId::X25519MlKem768Aes256Gcm => {
                    let sk_path = identity.ok_or(
                        "This vault uses Hybrid PQC (X25519 + ML-KEM-768). Please pass `--identity <your.pqkey>`.",
                    )?;
                    let sk = HybridSecretKey::load_from_file(&sk_path)?;
                    let (kind, restored) =
                        decrypt_file_hybrid_to_dir_with(&input, &output_dir, &sk, options)?;
                    println!("Decrypted ({kind:?}) -> {}", restored.display());
                }
                SuiteId::Argon2idAes256Gcm => {
                    let pass = prompt_password("Parola (Password): ")?;
                    let (kind, restored) =
                        decrypt_file_to_dir_with(&input, &output_dir, pass.as_bytes(), options)?;
                    println!("Decrypted ({kind:?}) -> {}", restored.display());
                }
            }
        }

        Commands::SecretEncrypt {
            output,
            recipient,
            standard,
            force,
        } => {
            if let Some(path) = output.as_deref().filter(|_| !force) {
                ensure_path_is_free(path)?;
            }
            let secret = Zeroizing::new(rpassword::prompt_password("Secret text (hidden): ")?);
            if secret.is_empty() {
                return Err("Secret text cannot be empty".into());
            }
            let armor = if let Some(pk_path) = recipient {
                let pk = HybridPublicKey::load_from_file(&pk_path)?;
                encrypt_secret_text_hybrid_armor(&secret, &pk)?
            } else {
                let pass = prompt_new_password()?;
                let profile = if standard {
                    KdfProfile::Standard
                } else {
                    KdfProfile::Paranoid
                };
                encrypt_secret_text_armor(&secret, pass.as_bytes(), profile)?
            };

            if let Some(out_path) = output {
                write_output_file(&out_path, armor.as_bytes(), force)?;
                println!("Encrypted secret written to {}", out_path.display());
            } else {
                println!("\n{armor}");
            }
        }

        Commands::SecretDecrypt { input, identity } => {
            let raw = if let Some(path) = input {
                fs::read(path)?
            } else {
                println!("Paste armored PQVAULT block, then press Ctrl-D:");
                let mut buf = Vec::new();
                io::stdin().read_to_end(&mut buf)?;
                buf
            };

            let secret = if let Some(sk_path) = identity {
                let sk = HybridSecretKey::load_from_file(&sk_path)?;
                decrypt_secret_text_hybrid(&raw, &sk)?
            } else {
                let pass = prompt_password("Parola (Password): ")?;
                decrypt_secret_text(&raw, pass.as_bytes())?
            };
            println!("\n{}", *secret);
        }

        Commands::Migrate {
            input,
            output,
            from_identity,
            to_recipient,
            to_paranoid,
            armor,
            force,
        } => {
            if !force {
                ensure_path_is_free(&output)?;
            }
            let inspect = inspect_file(&input)?;

            let source_sk = match (&inspect.header.suite, from_identity) {
                (SuiteId::X25519MlKem768Aes256Gcm, Some(sk_path)) => {
                    Some(HybridSecretKey::load_from_file(&sk_path)?)
                }
                (SuiteId::X25519MlKem768Aes256Gcm, None) => {
                    return Err(
                        "Source vault is Hybrid PQC. Pass `--from-identity <old.pqkey>`.".into(),
                    );
                }
                (SuiteId::Argon2idAes256Gcm, _) => None,
            };

            let source_pass = if source_sk.is_none() {
                Some(prompt_password("Current password: ")?)
            } else {
                None
            };

            let target_pk = match to_recipient {
                Some(pk_path) => Some(HybridPublicKey::load_from_file(&pk_path)?),
                None => None,
            };

            let target_pass = if target_pk.is_none() {
                Some(prompt_new_password()?)
            } else {
                None
            };

            let unlock = match (&source_sk, &source_pass) {
                (Some(sk), _) => UnlockCredential::HybridSecretKey(sk),
                (None, Some(p)) => UnlockCredential::Password(p.as_bytes()),
                _ => unreachable!(),
            };

            let target = match (&target_pk, &target_pass) {
                (Some(pk), _) => TargetCredential::HybridPublicKey(pk),
                (None, Some(p)) => TargetCredential::Password {
                    password: p.as_bytes(),
                    profile: if to_paranoid {
                        KdfProfile::Paranoid
                    } else {
                        KdfProfile::Standard
                    },
                },
                _ => unreachable!(),
            };

            let report = migrate_file_with(&input, &output, unlock, target, armor, force)?;
            println!(
                "Migrated in RAM: {} -> {} ({})",
                report.from_suite,
                report.to_suite,
                output.display()
            );
        }

        Commands::Inspect { input } => {
            let report = inspect_file(&input)?;
            print_inspect_report(&input, &report);
        }

        Commands::Guard { action } => match action {
            GuardCommands::Check { key } => {
                let report = run_preflight_check(key.as_deref());
                print_preflight_report(&report);
            }
            GuardCommands::ScanEmail { input } => {
                let report = scan_eml_file(&input)?;
                print_email_report(&input, &report);
            }
        },

        Commands::Chat => {
            chat::run_chat()?;
        }

        Commands::Ui { port, ollama } => {
            ui::run_ui_server(port, ollama)?;
        }
    }

    Ok(())
}
