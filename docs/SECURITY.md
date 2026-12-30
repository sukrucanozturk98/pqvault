# Security & Threat Model

PQVault aims to be honest and transparent about both what it protects against and what it cannot solve alone.

---

## Cryptographic Primitives (v0.2)

No custom cryptographic algorithms are implemented. PQVault relies exclusively on standard, audited RustCrypto / dalek primitives:

- **Hybrid Post-Quantum Key Encapsulation:** `X25519` (`x25519-dalek`) + `ML-KEM-768` (`ml-kem`, NIST FIPS 203) combined via `HKDF-SHA-256` with full transcript binding. An attacker must break **both** classical X25519 and post-quantum ML-KEM-768 to recover the symmetric key.
- **Password Key Derivation:** `Argon2id` (RFC 9106) — 64 MiB / 3 iterations (`Standard`) or 256 MiB / 4 iterations (`Paranoid`) with a fresh 128-bit OS CSPRNG salt per vault.
- **Authenticated Encryption:** `AES-256-GCM` with a fresh 96-bit OS CSPRNG nonce per vault and full header binding via AAD.
- **Memory & Key Hygiene:** Derived keys, passwords, and decrypted secrets are wrapped in `zeroize::Zeroizing` so sensitive buffers are wiped from RAM on drop. Saved `.pqkey` secret keys are written with `0600` permissions on Unix.
- **In-RAM Migration:** `pqvault migrate` re-encrypts vaults across suites purely in RAM without writing plaintext to disk.
- **Archive Safety:** Directory extraction rejects path traversal (`..`, absolute paths, Windows prefixes) and symlinks/hardlinks.
- **No Silent Overwrites:** Key generation never replaces a key file. Restoring a vault refuses existing paths and hidden top-level names unless `--force` / `--allow-hidden` is given, and never merges into an existing folder. Restored files are created with `0600` permissions on Unix.

---

## What PQVault Protects Against

1. **Data-at-rest theft & cloud breaches:** Stolen `.pqv` files (from cloud storage, USB drives, or compromised disks while locked) reveal neither plaintext nor original filenames.
2. **"Harvest Now, Decrypt Later" (Quantum threats):** Hybrid `X25519 + ML-KEM-768` protects public-key vaults against both classical and quantum adversaries; 256-bit `AES-256-GCM` maintains ~128-bit post-quantum security against Grover's algorithm.
3. **Algorithm deprecation / AI cryptanalysis:** Versioned `.pqv` headers and `pqvault migrate` enable rapid upgrades if any algorithm weakens.
4. **Silent tampering:** Any single-bit modification to either the header or ciphertext causes immediate authentication failure.
5. **Server/API breaches:** PQVault has zero servers, zero telemetry, and makes no network calls by default. `pqvault ui --ollama` opts in to sending unrecognised chat messages to a model on `127.0.0.1:11434`. Cloud-hosted models are skipped and messages that look like a seed phrase, password, or key are withheld, but this is a heuristic: never type secrets into the chat box.

---

## What PQVault Cannot Protect Against Alone

1. **Compromised host OS during unlock:** If an active keylogger, screen recorder, or memory-scraping malware is already running on your computer *while* you type your password or view a decrypted secret, no user-space encryption tool can prevent it from observing the live session. For high-value cold-wallet backups, run PQVault on an **air-gapped** machine.
2. **Weak passwords:** Even memory-hard `Argon2id` cannot save a short or dictionary password. Use a high-entropy passphrase (e.g., 6+ random words) or Hybrid Post-Quantum keypairs.
3. **Independent audit status:** While PQVault uses audited cryptographic crates, this codebase itself has not yet undergone a formal third-party security audit. Treat it as an additional layer of protection alongside standard cold-wallet best practices.
