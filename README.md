# PQVault

[![CI](https://github.com/sukrucanozturk98/pqvault/actions/workflows/ci.yml/badge.svg)](https://github.com/sukrucanozturk98/pqvault/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Lock your files before you put them in the cloud.** PQVault encrypts files and folders on your own computer, with a password or a post-quantum key pair. You can then store the locked copy on Google Drive, iCloud, Dropbox, or a USB stick: whoever gets hold of it cannot read what is inside without your password or key. Use it from the command line or from a local web page in English or Turkish. Written in Rust.

[Türkçe özet](#türkçe)

![Encrypting a PDF with a new post-quantum key in the local web page, saving the key, then opening the encrypted file again](docs/demo.gif)

> [!WARNING]
> **Experimental. Not independently audited.** The file format may still change. Do not make PQVault the only protection, or the only copy, of anything you cannot afford to lose. That includes wallet seed phrases. If you need a mature tool today, use [age](https://github.com/FiloSottile/age).

**PQVault is an experiment, and it needs your feedback.** Try it on files you have copies of, then [open an issue](https://github.com/sukrucanozturk98/pqvault/issues/new) and tell us what broke, what confused you, or what is missing. Reviews of the cryptography and the file format are especially useful. For security problems, please use a [private report](https://github.com/sukrucanozturk98/pqvault/security/advisories/new) instead.

**Upgrading from v0.4 or earlier?** Those versions have known security problems and should not be used. The [changelog](CHANGELOG.md) lists what was wrong, how it was fixed, and what to check. Your existing keys and vaults still open.

## What it does

- **Password mode:** Argon2id and AES-256-GCM.
- **Key pair mode:** X25519 combined with ML-KEM-768 (FIPS 203), so an attacker has to break both. The file itself is encrypted with AES-256-GCM.
- **Folders:** packed and encrypted as one file.
- **Short secrets:** encrypted to plain text you can print or paste.
- **Migration:** move a vault to a new password or key without writing the decrypted data to disk.
- **Local web page:** drag and drop in the browser, served only on `127.0.0.1`.

## Install

| Computer | Download |
|---|---|
| Mac with Apple silicon (M1 or later) | [pqvault-macos-arm64.tar.gz](https://github.com/sukrucanozturk98/pqvault/releases/latest/download/pqvault-macos-arm64.tar.gz) |
| Mac with an Intel processor | [pqvault-macos-x86_64.tar.gz](https://github.com/sukrucanozturk98/pqvault/releases/latest/download/pqvault-macos-x86_64.tar.gz) |
| Linux, Intel or AMD | [pqvault-linux-x86_64.tar.gz](https://github.com/sukrucanozturk98/pqvault/releases/latest/download/pqvault-linux-x86_64.tar.gz) |
| Linux, ARM | [pqvault-linux-arm64.tar.gz](https://github.com/sukrucanozturk98/pqvault/releases/latest/download/pqvault-linux-arm64.tar.gz) |
| Windows 10 or 11 | [pqvault-windows-x86_64.zip](https://github.com/sukrucanozturk98/pqvault/releases/latest/download/pqvault-windows-x86_64.zip) |

For example, on a Mac with Apple silicon:

```bash
curl -LO https://github.com/sukrucanozturk98/pqvault/releases/latest/download/pqvault-macos-arm64.tar.gz
tar -xzf pqvault-macos-arm64.tar.gz
./pqvault-macos-arm64/pqvault ui
```

The Mac files are not signed with an Apple developer certificate, so macOS may block one you download in a browser. Downloading it with `curl`, as above, avoids this.

On Windows, open PowerShell in the folder where you want it:

```powershell
curl.exe -LO https://github.com/sukrucanozturk98/pqvault/releases/latest/download/pqvault-windows-x86_64.zip
Expand-Archive pqvault-windows-x86_64.zip .
.\pqvault-windows-x86_64\pqvault.exe ui
```

The Windows file is not signed, so Windows may warn about an unknown publisher if you download it in a browser.

To check a download for damage, compare it with [SHA256SUMS](https://github.com/sukrucanozturk98/pqvault/releases/latest/download/SHA256SUMS).

The commands below assume `pqvault` is in a folder on your `PATH`, such as `/usr/local/bin`.

Or build it yourself with Rust 1.88 or newer:

```bash
cargo install --locked --git https://github.com/sukrucanozturk98/pqvault pq-cli
```

This installs a program called `pqvault`. The tests run on macOS, Linux and Windows.

## Use

### In the browser

```bash
pqvault ui
```

Then open <http://127.0.0.1:7878>.

### With a password

```bash
pqvault encrypt report.pdf
pqvault decrypt report.pdf.pqv -o restored
```

### Before uploading to the cloud

```bash
pqvault keygen -o mykey
pqvault encrypt Documents --recipient mykey.pqpub -o backup-01.pqv
```

Upload `backup-01.pqv` with your cloud service's own app or website. PQVault does not upload anything itself. To open it later, download it and run:

```bash
pqvault decrypt backup-01.pqv --identity mykey.pqkey -o restored
```

- **Never upload `mykey.pqkey`.** Anyone who has both files can open the vault. Keep a copy of the key somewhere else, such as a USB stick.
- **Choose a neutral file name** with `-o`. Otherwise the vault is named after the original, such as `Documents.pqv`, and the cloud service can see that.
- **Try opening the vault before you delete any original.**
- A vault does not update itself. After changing a file, encrypt and upload it again. Copies you uploaded earlier without encryption stay readable until you delete them.

### With a key pair

```bash
pqvault keygen -o alice
pqvault encrypt report.pdf --recipient alice.pqpub
pqvault decrypt report.pdf.pqv --identity alice.pqkey -o restored
```

Share `alice.pqpub`. Keep `alice.pqkey` private and backed up: it is stored unencrypted, and without it the files cannot be opened. Before you use someone else's public key, compare its fingerprint with them over another channel, such as a phone call.

### Other commands

| Command | What it does |
|---|---|
| `pqvault inspect FILE` | Shows how a vault is encrypted, without opening it |
| `pqvault migrate OLD -o NEW --to-recipient alice.pqpub` | Re-encrypts a vault to a key pair |
| `pqvault secret-encrypt` | Encrypts a short text to printable output |
| `pqvault secret-decrypt FILE` | Decrypts it again |
| `pqvault chat` | Simple guided mode in the terminal |

PQVault stops rather than guess when something could go wrong:

| Option | Allows |
|---|---|
| `--force` | Replacing an existing file |
| `--allow-hidden` | Restoring a name that starts with a dot, such as `.env` |
| `--allow-large` | Restoring a folder over 4 GiB or 500,000 entries |
| `--follow-symlinks` | Packing what symbolic links point to (common in `node_modules`) |

## Should I use this or age?

For most people, [age](https://github.com/FiloSottile/age) is the better choice. It is mature, widely used, and has several compatible implementations. Its key pairs are also post-quantum by default since v1.4.0.

| | PQVault | age 1.4 |
|---|---|---|
| Maturity | New and experimental | Established |
| Post-quantum key pairs | X25519 + ML-KEM-768 | X25519 + ML-KEM-768 |
| Password hashing | Argon2id | scrypt |
| File encryption | AES-256-GCM | ChaCha20-Poly1305 |
| Large files | Loaded fully into memory | Streamed |
| Folders | Built in | Combine with `tar` |
| Graphical interface | Local web page, English and Turkish | None built in |
| Password-protected key files | No | Yes |
| Hardware keys and plugins | No | Yes |
| Proves who sent a file | No | No |

PQVault may suit you if you want a graphical page or built-in folder support, or if you want to read a small codebase that shows how hybrid post-quantum encryption fits together.

## What it does not protect

- **Some details stay visible.** Contents and original names are encrypted, but the vault's own file name is not, and by default it repeats the original name. Anyone holding a vault can also see its size, whether it holds a file, a folder, or a secret text, its password-hashing settings, and the fingerprint of the key it was made for.
- **The sender is not verified.** Anyone with your public key can create a vault for you. Treat what you decrypt like any other file you were sent.
- **An infected computer sees everything** while you type a password or open a file.
- **Weak passwords can still be guessed.** Use several random words.
- **Memory wiping is best effort.** Copies can remain in swap, the terminal, or the browser.

PQVault itself makes no internet connections. `pqvault ui --ollama` is optional and off by default. It sends chat messages that the built-in assistant does not understand to an Ollama model on your computer.

The [threat model](docs/SECURITY.md) has the details, and the [format specification](docs/SPEC.md) describes the files byte by byte.

## Experimental: `pqvault guard`

`guard check` looks for screen-sharing tools and risky settings. `guard scan-email FILE.eml` looks for common signs of phishing. Both are simple pattern checks and are easy to evade. For example, the email scan currently misses links in HTML and anything Base64-encoded. **A clean result does not mean you are safe.**

## Development

```bash
cargo test --workspace
node --test crates/pq-cli/tests/ui_keys.test.mjs
```

| Path | Contents |
|---|---|
| `crates/pq-crypto` | Encryption, file format, keys, folder packing |
| `crates/pq-cli` | Command line and local web page |
| `crates/pq-guard` | Experimental host and email checks |
| `docs` | Threat model and format specification |

The cryptography comes from the RustCrypto and dalek libraries. Of those, `ml-kem` states that it has never been independently audited. How PQVault combines them has not been audited either, so review is welcome. Please [report security problems privately](https://github.com/sukrucanozturk98/pqvault/security/advisories/new), not in a public issue.

Planned: password-protected key files, and signatures (Ed25519 + ML-DSA-65).

## Türkçe

**Dosyalarını buluta koymadan önce kilitle.** PQVault, dosya ve klasörlerini kendi bilgisayarında parolayla veya kuantum sonrası anahtar çiftiyle şifreler. Kilitli kopyayı Google Drive, iCloud, Dropbox veya USB bellekte saklayabilirsin: ele geçiren biri, parolan veya anahtarın olmadan içindekileri okuyamaz. Yüklemeyi PQVault değil, sen yaparsın. Komut satırından ya da Türkçe yerel web sayfasından kullanılır.

![Yerel web sayfasında bir PDF'i yeni bir kuantum sonrası anahtarla şifreleme, anahtarı kaydetme ve dosyayı yeniden açma](docs/demo-tr.gif)

> [!WARNING]
> **Deneyseldir, bağımsız denetimden geçmemiştir.** Kaybetmeyi göze alamayacağın verilerin, özellikle cüzdan kurtarma kelimelerinin, tek koruması veya tek kopyası olarak kullanma.

**Geri bildirimine ihtiyacımız var.** Kopyası olan dosyalarla dene; bozulan, kafa karıştıran veya eksik bulduğun her şeyi [issue açarak](https://github.com/sukrucanozturk98/pqvault/issues/new) yaz. Türkçe yazabilirsin. Güvenlik açıklarını ise [özel olarak bildir](https://github.com/sukrucanozturk98/pqvault/security/advisories/new).

**v0.4 veya öncesini kullanma:** bilinen güvenlik sorunları var. Neyin düzeldiğini [değişiklik günlüğünde](CHANGELOG.md) (İngilizce) görebilirsin. Eski anahtarların ve kasaların açılmaya devam eder.

Rust kurman gerekmez. Apple işlemcili (M1 ve sonrası) bir Mac'te:

```bash
curl -LO https://github.com/sukrucanozturk98/pqvault/releases/latest/download/pqvault-macos-arm64.tar.gz
tar -xzf pqvault-macos-arm64.tar.gz
./pqvault-macos-arm64/pqvault ui
```

Ardından <http://127.0.0.1:7878> adresini aç ve Türkçe için sağ üstteki **TR**'ye bas. Windows komutları ve diğer bilgisayarlar için dosyalar [yukarıdaki tabloda](#install).

İstersen Rust 1.88 veya üstüyle kendin derle:

```bash
cargo install --locked --git https://github.com/sukrucanozturk98/pqvault pq-cli
```

Sonra arayüzü başlat. Sayfa İngilizce açılır, Türkçe için sağ üstteki **TR**'ye bas:

```bash
pqvault ui
```

`.pqkey` dosyanı kimseyle paylaşma, buluta yükleme ve başka bir yerde yedekle: o olmadan dosyaların açılamaz. Kilitli dosyanın adı buluta açık görünür, bu yüzden yüklemeden önce `yedek-01.pqv` gibi nötr bir ad ver. Asıl dosyayı silmeden önce kilitli kopyanın açıldığını dene.

## License

[MIT](LICENSE)
