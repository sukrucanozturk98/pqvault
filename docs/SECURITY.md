# Security & Threat Model

PQVault aims to be honest and transparent about both what it protects against and what it cannot solve alone.

---

## Cryptographic Primitives

PQVault does not implement its own cryptographic algorithms. It uses the RustCrypto and dalek libraries. Not all of them are audited: the `ml-kem` crate states that it has never been independently audited. How PQVault combines them (the key combiner and the file format) is its own design and has not been audited either.

- **Hybrid Post-Quantum Key Encapsulation:** `X25519` (`x25519-dalek`) + `ML-KEM-768` (`ml-kem`, NIST FIPS 203) combined via `HKDF-SHA-256` with full transcript binding. An attacker must break **both** classical X25519 and post-quantum ML-KEM-768 to recover the symmetric key.
- **Password Key Derivation:** `Argon2id` (RFC 9106) — 64 MiB / 3 iterations (`Standard`) or 256 MiB / 4 iterations (`Paranoid`) with a fresh 128-bit OS CSPRNG salt per vault.
- **Authenticated Encryption:** `AES-256-GCM` with a fresh 96-bit OS CSPRNG nonce per vault and full header binding via AAD.
- **Memory & Key Hygiene (best effort):** Passwords, secret keys, derived keys, Argon2id working memory, and decrypted data are wiped from RAM when no longer needed. This cannot cover everything: copies on the stack, inside the compression and JSON libraries, in swap, in the terminal, and in the browser used by `pqvault ui` are outside its control. Saved `.pqkey` secret keys can be read only by you: `0600` permissions on macOS and Linux, a single access entry on Windows. Drives formatted as FAT or exFAT, common for USB sticks, do not support this.
- **Key Fingerprints:** Fingerprints are 128 bits. Fingerprints from v0.4 were 48 bits, short enough to forge: compare the full new one before trusting a key.
- **Key Validation:** Malformed or weak public keys, and secret keys that do not match their public key, are rejected before use.
- **Bounded Unpacking:** Restoring a folder stops at 4 GiB or 500,000 entries unless `--allow-large` is given, and removes what it had unpacked.
- **Bounded Key Derivation:** Vaults asking for more than 1 GiB, 10 iterations, or 4 lanes of Argon2id are rejected before any work is done.
- **Local UI:** Requests whose `Host` or `Origin` is not `127.0.0.1` or `localhost` on the server's own port are refused (DNS rebinding), in addition to the per-session token.
- **In-RAM Migration:** `pqvault migrate` re-encrypts vaults across suites purely in RAM without writing plaintext to disk.
- **Archive Safety:** Directory extraction rejects path traversal (`..`, absolute paths, Windows prefixes) and symlinks/hardlinks. On Windows, names with a special meaning, such as `CON` or `a.txt:stream`, are refused as well. Folders containing symbolic links are not packed unless `--follow-symlinks` is given, because following a link can pull in files from elsewhere.
- **No Silent Overwrites:** Key generation never replaces a key file. Restoring a vault refuses existing paths and hidden top-level names unless `--force` / `--allow-hidden` is given, and never merges into an existing folder. `encrypt`, `secret-encrypt`, and `migrate` also refuse existing output files without `--force`. A restored file gets the same private permissions as a secret key; files inside a restored folder do not on Windows.

---

## What PQVault Protects Against

1. **Data-at-rest theft & cloud breaches:** Stolen `.pqv` files (from cloud storage, USB drives, or compromised disks while locked) reveal neither plaintext nor the original filename stored inside. The vault's own file name is visible, and by default it is the original name plus `.pqv`; choose another with `-o`. They do reveal their size, whether they hold a file, a folder, or a secret text, the Argon2id settings, and the recipient's key fingerprint.
2. **"Harvest Now, Decrypt Later" (Quantum threats):** Hybrid `X25519 + ML-KEM-768` protects public-key vaults against both classical and quantum adversaries; 256-bit `AES-256-GCM` maintains ~128-bit post-quantum security against Grover's algorithm.
3. **Algorithm deprecation:** Versioned `.pqv` headers and `pqvault migrate` allow moving to new algorithms. Migrating does not protect old copies that someone has already taken.
4. **Silent tampering:** Any single-bit modification to either the header or ciphertext causes immediate authentication failure.
5. **Server/API breaches:** PQVault has zero servers, zero telemetry, and makes no network calls by default. `pqvault ui --ollama` opts in to sending unrecognised chat messages to a model on `127.0.0.1:11434`. Cloud-hosted models are skipped and messages that look like a seed phrase, password, or key are withheld, but this is a heuristic: never type secrets into the chat box.

---

## What PQVault Cannot Protect Against Alone

1. **Compromised host OS during unlock:** If an active keylogger, screen recorder, or memory-scraping malware is already running on your computer *while* you type your password or view a decrypted secret, no user-space encryption tool can prevent it from observing the live session. For high-value cold-wallet backups, run PQVault on an **air-gapped** machine.
2. **Weak passwords:** Even memory-hard `Argon2id` cannot save a short or dictionary password. Use a high-entropy passphrase (e.g., 6+ random words) or Hybrid Post-Quantum keypairs.
3. **Independent audit status:** PQVault has not had an independent security audit. Do not rely on it as the only protection, or the only copy, of anything you cannot afford to lose.
4. **Unknown senders:** Vaults are not signed. Anyone with your public key can create a valid vault for you, with any name and contents inside.
5. **Loss of the secret key:** `.pqkey` files are stored unencrypted. Anyone who copies one can open your vaults, and if you lose it, nobody can.

---

## Reporting a Vulnerability

Please [report it privately](https://github.com/sukrucanozturk98/pqvault/security/advisories/new) instead of opening a public issue.
