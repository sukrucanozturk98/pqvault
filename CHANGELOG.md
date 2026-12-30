# Changelog

## 0.5.2

- A download for Windows. The tests now run there as well.
- On Windows, secret key files can be read only by you, vaults containing names with a special
  meaning (such as `CON` or `a.txt:stream`) are refused, and the computer check lists running
  programs.
- The computer check says so when it could not list running programs.

## 0.5.1

- Downloads for macOS and Linux, so installing Rust is no longer required.
- The web page now opens in English, with Turkish one click away, and no longer mixes the two.
- The terminal assistant (`pqvault chat`) replies in English. Turkish commands still work.
- In English, the "Scan My Computer" card and requests such as "generate key" now work instead of
  showing the help message.
- Scans that find nothing no longer say "clean", and claims such as "100% offline" and
  "zero-network" are gone from the program.
- The web page has a new look: dark violet, with an interference pattern behind the cards.
- The web page uses plain words: lock a file "with a password" or "with a key file".
- Saying that you lost your key or password now explains what can be done. It used to offer a new
  key, which cannot open old files.
- The assistant understands more everyday requests, and the page explains what to do with folders.
- The web page now really accepts files up to 64 MiB. The limit was about 48 MiB.

## 0.5.0

A review of v0.4 found ways to lose data, leak secrets, and be misled about whose key you
were using. This release fixes them. **Do not use v0.4 or earlier.**

Keys and vaults made with v0.4 still open.

### If you used v0.4

- **Check your keys.** If you generated more than one key pair in the web page, a download
  button could save a different key than the one shown. Confirm that your `.pqkey` opens
  your files while you still have the originals.
- **Compare fingerprints again.** The old short ones could be forged.
- **Did you type a seed phrase or password into the chat box while Ollama was running?** It
  may have been passed to the model, including a cloud-hosted one. Treat it as exposed.

### Data loss

| v0.4 | Now |
|---|---|
| The web page could save the wrong secret key after a second key was generated | Each button saves its own key, and an encrypted file cannot be downloaded before its key |
| `keygen` replaced existing key files | It refuses |
| Opening a vault could overwrite files such as `.zshrc`, write through symbolic links, and merge into folders such as `.ssh` | Existing paths and hidden names are refused unless you allow them; folders are never merged |
| `encrypt`, `secret-encrypt` and `migrate` overwrote their output | They refuse without `--force` |
| Sparse files in a folder could be dropped without any message | They are kept, and unknown entries cause an error |

### Leaks

| v0.4 | Now |
|---|---|
| Chat messages, including seed phrases, went to Ollama whenever it was running, even with a cloud model | Off by default; cloud models are skipped, and messages that look like secrets are held back |
| A malicious website could reach the local page through DNS rebinding and read its access token | Requests with a foreign `Host` or `Origin` are refused |
| Passwords, keys and decrypted data stayed in memory after use | They are wiped where PQVault controls the memory |
| Packing a folder followed symbolic links to files outside it | It stops unless you pass `--follow-symlinks` |

### Hostile files and keys

| v0.4 | Now |
|---|---|
| Fingerprints were 48 bits, short enough to forge | 128 bits; the old one is the start of the new one |
| Weak or malformed public keys were accepted | They are rejected, as are secret keys that do not match their public key |
| A small vault could demand hours of password hashing | Limited to 1 GiB, 10 iterations and 4 lanes |
| A small vault could unpack to fill the disk | Stops at 4 GiB or 500,000 entries unless you pass `--allow-large` |
| `inspect` printed control characters hidden in a vault header to the terminal | Such vaults are rejected |
| An email containing the letter `İ` could crash the phishing scan | Fixed |

### Known limitations

PQVault is still experimental and has not been independently audited. Vaults are not
signed, `.pqkey` files are not password-protected, and the email scan is easy to evade. See
the [threat model](docs/SECURITY.md).

## 0.4.0 and earlier

Early development versions: password and hybrid post-quantum encryption (0.2), the host and
email checks (0.3), and the web page and chat (0.4).
