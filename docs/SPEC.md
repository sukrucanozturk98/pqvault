# PQVault File Format Specification (`PQV1`)

This document defines the open, self-describing `.pqv` binary format (v1) and its ASCII Armor representation so encrypted archives remain independently readable long-term.

---

## 1. Binary Envelope Layout

```text
+--------------------+----------------------+-----------------------+----------------------------+
| MAGIC (5 bytes)    | HEADER_LEN (4 bytes) | HEADER_JSON (N bytes) | CIPHERTEXT + TAG (rest)    |
| 0x50 51 56 31 00   | u32 Big-Endian       | UTF-8 JSON            | AES-256-GCM output         |
+--------------------+----------------------+-----------------------+----------------------------+
|<------------------------- AEAD Additional Authenticated Data (AAD) ---------------------------->|
```

- **`MAGIC`**: Exact 5 bytes `b"PQV1\0"`.
- **`HEADER_LEN`**: Unsigned 32-bit big-endian integer (`1 <= N <= 65536`).
- **AAD Binding**: The exact byte slice `MAGIC || HEADER_LEN || HEADER_JSON` is passed as Additional Authenticated Data (AAD) to `AES-256-GCM`. Any single-bit alteration to the header or ciphertext invalidates the 128-bit GCM authentication tag.

---

## 2. Supported Cipher Suites

### Suite A: `argon2id-aes256gcm` (Password Mode)
```json
{
  "version": 1,
  "suite": "argon2id-aes256gcm",
  "payload_kind": "file",
  "kdf": {
    "salt_b64": "<16-byte random salt, Base64>",
    "m_cost_kib": 65536,
    "t_cost": 3,
    "p_cost": 1
  },
  "nonce_b64": "<12-byte random nonce, Base64>"
}
```

Readers must reject `m_cost_kib > 1048576`, `t_cost > 10`, or `p_cost > 4` before deriving a key: these values are only authenticated after derivation.

### Suite B: `x25519-mlkem768-aes256gcm` (Hybrid Post-Quantum Public-Key Mode)
```json
{
  "version": 1,
  "suite": "x25519-mlkem768-aes256gcm",
  "payload_kind": "file",
  "hybrid": {
    "recipient_fingerprint": "1D9A-1059-104C-93B0-5E27-C8F1-0A6D-B442",
    "eph_x25519_pk_b64": "<32-byte ephemeral X25519 public key, Base64>",
    "mlkem768_ct_b64": "<1088-byte ML-KEM-768 ciphertext, Base64>"
  },
  "nonce_b64": "<12-byte random nonce, Base64>"
}
```
- **Hybrid Key Combiner (`HKDF-SHA-256`)**:
  - `IKM = ss_x25519 (32 B) || ss_mlkem768 (32 B)`
  - `info = "pqvault-v1-x25519-mlkem768-aes256gcm" || eph_x25519_pk || recipient_x25519_pk || SHA256(mlkem768_ct)`
  - Output: 32-byte `AES-256-GCM` key.

- **Key Fingerprint**: the first 16 bytes of `SHA256("pqvault-pk-v1" || x25519_pk || mlkem768_ek)` in uppercase hex, in eight groups of four joined by `-`. v0.4 used only the first three groups, so older fingerprints are a prefix of the current ones. `recipient_fingerprint` is informational; readers must accept both lengths and reject anything other than hex digits and `-`.
- **Key Validation**: before use, public keys must have a contributory (not low-order) X25519 point and an ML-KEM-768 key of 1184 bytes whose coefficients are all below 3329 (FIPS 203, section 7.2). Secret keys must match their embedded public key. Readers must also reject a low-order `eph_x25519_pk`.

---

## 3. Encrypted Inner Payload

Once decrypted, the plaintext has the following layout (hiding the original filename inside the ciphertext):

```text
+--------------------+-----------------------+--------------------+
| META_LEN (4 bytes) | META_JSON (M bytes)   | RAW_DATA (rest)    |
| u32 Big-Endian     | {"name": "..."}       | File / tar.gz / text|
+--------------------+-----------------------+--------------------+
```

- When `payload_kind == "directory"`, `RAW_DATA` is a gzip-compressed POSIX tar archive. Readers should cap the unpacked size and entry count (PQVault defaults: 4 GiB and 500,000).
- When `payload_kind == "secret_text"`, `RAW_DATA` is raw UTF-8 bytes and `name` is `""`.

---

## 4. ASCII Armor Representation

For printable cold-wallet backups and text transport, the raw `.pqv` binary is Base64-encoded and wrapped at 64 characters per line:

```text
-----BEGIN PQVAULT ENCRYPTED DATA-----
<64-char Base64 lines>
-----END PQVAULT ENCRYPTED DATA-----
```
