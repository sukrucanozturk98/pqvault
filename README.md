# PQVault

[![CI](https://github.com/sukrucanozturk98/pqvault/actions/workflows/ci.yml/badge.svg)](https://github.com/sukrucanozturk98/pqvault/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **Crypto-agile, zero-network, hybrid Post-Quantum vault** for files, project folders, and cold-wallet secrets — written in Rust.

PQVault is designed to protect sensitive data against long-term **"Harvest Now, Decrypt Later"** threats while remaining 100% offline, open-format, and upgradable if cryptographic algorithms ever weaken.

---

## Features (v0.4)

- **100% Offline Guided Conversational UI (`pqvault ui`):** Single-screen Swiss Archival Minimalism interface with guided step cards (drag-and-drop file encryption/decryption, cold-wallet ASCII Armor, auto Hybrid PQC keygen/migrate, PQGuard live defense) and an opt-in local Ollama (`127.0.0.1:11434`) bridge (`pqvault ui --ollama`, off by default) that only receives chat messages the built-in router does not understand — bound strictly to `127.0.0.1` with ephemeral per-session CSRF token and strict CSP.
- **Hybrid Post-Quantum Public-Key Encryption:** `X25519` + `ML-KEM-768` *(NIST FIPS 203)* + `HKDF-SHA-256` + `AES-256-GCM` with short out-of-band key fingerprints (`XXXX-XXXX-XXXX`).
- **Quantum-Resistant Password Suite:** `Argon2id` (64 MiB Standard / 256 MiB Paranoid) + `AES-256-GCM`.
- **Crypto-Agile In-RAM Migration (`migrate`):** Upgrade existing vaults between suites or keys purely in RAM — plaintext never touches disk.
- **Offline Defense Layer (`pq-guard`):** Pre-flight host check (`.pqkey` permissions, runtime injection env vars, active screen/remote tools) and offline `.eml` phishing/spoofing analyzer.
- **Encrypt Anything:** Single files (photos, PDFs, backups), entire project directories (recursively archived with path-traversal protection), and cold-wallet seed phrases.
- **Zero Metadata Leakage:** Original filenames and directory names are encrypted *inside* the ciphertext, never stored in plaintext headers.
- **Cold-Wallet ASCII Armor:** Printable `-----BEGIN PQVAULT ENCRYPTED DATA-----` output and diskless decryption with automatic RAM wiping (`zeroize`).

---

## Quick Start

```bash
# Run all automated security, hybrid ML-KEM-768, bit-flip, and migration tests
cargo test --workspace

# Generate a Hybrid Post-Quantum keypair (X25519 + ML-KEM-768)
cargo run -- keygen -o alice

# Encrypt a file or project folder with Hybrid PQC (or omit --recipient for password mode)
cargo run -- encrypt ./secret.pdf --recipient alice.pqpub
cargo run -- encrypt ./my_project --paranoid

# Inspect a .pqv file without needing the password or key
cargo run -- inspect ./secret.pdf.pqv

# Decrypt back to original file/folder
cargo run -- decrypt ./secret.pdf.pqv --identity alice.pqkey -o ./restored

# Existing files are never replaced without --force; names like `.env` need --allow-hidden

# Crypto-agile upgrade: migrate a password vault -> Hybrid PQC purely in RAM
cargo run -- migrate ./old.pqv -o ./upgraded.pqv --to-recipient alice.pqpub

# Pre-flight host security check & offline phishing `.eml` scan
cargo run -- guard check --key alice.pqkey
cargo run -- guard scan-email ./suspicious.eml

# Launch the 100% offline drag-and-drop & chat UI on http://127.0.0.1:7878
cargo run -- ui

# Or launch the terminal TR/EN assistant
cargo run -- chat
```

---

## Workspace Architecture

```text
pqvault/
├── crates/
│   ├── pq-crypto/    # Core library: .pqv format, X25519 + ML-KEM-768, Argon2id + AES-256-GCM, migrate
│   ├── pq-guard/     # Offline host pre-flight checker & .eml phishing/spoofing analyzer
│   └── pq-cli/       # CLI commands + offline TR/EN chat assistant
└── docs/
    ├── SPEC.md       # Open .pqv v1 binary & ASCII Armor specification
    └── SECURITY.md   # Honest threat model & limitations
```

---

## Roadmap

- **v0.1 (Done):** Cargo Workspace, `.pqv` crypto-agile envelope, `Argon2id + AES-256-GCM`, file/folder/cold-wallet armor, `inspect`, offline `chat`.
- **v0.2 (Done):** Hybrid Post-Quantum public-key suite (`X25519 + ML-KEM-768`, NIST FIPS 203), key fingerprints (`XXXX-XXXX-XXXX`), and one-command in-RAM `migrate`.
- **v0.3 (Done):** `pq-guard` — offline pre-flight host & key hygiene check + `.eml` phishing/spoofing analyzer.
- **v0.4 (Current):** Embedded 100% offline `127.0.0.1` drag-and-drop + chat UI (`pqvault ui`) powered by the exact same single Rust binary.
- **v0.5 (Planned):** `Ed25519 + ML-DSA-65` (NIST FIPS 204) hybrid digital signatures & Shamir Secret Sharing (M-of-N cold-wallet splits).

---

## License

Licensed under the [MIT License](LICENSE).
