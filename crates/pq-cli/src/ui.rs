use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use pq_crypto::{
    HybridPublicKey, HybridSecretKey, KdfProfile, PayloadKind, TargetCredential, UnlockCredential,
    decode_auto, decrypt_secret_text, decrypt_secret_text_hybrid, decrypt_with_password,
    decrypt_with_secret_key, encode_armor, encrypt_secret_text_armor,
    encrypt_secret_text_hybrid_armor, encrypt_with_password, encrypt_with_public_key,
    generate_hybrid_keypair, inspect_bytes, migrate_bytes, wipe,
};
use pq_guard::{run_preflight_check, scan_eml_str};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const INDEX_HTML_TEMPLATE: &str = include_str!("../assets/index.html");
const MAX_HEAD_BYTES: usize = 16 * 1024;
const CLIENT_TIMEOUT: Duration = Duration::from_secs(30);
/// The page accepts files up to 64 MiB, which Base64 makes a third larger.
const MAX_BODY_BYTES: usize = 90 * 1024 * 1024;

/// Starts the 100% local (`127.0.0.1`) PQVault web UI with an ephemeral per-session CSRF token.
///
/// `ollama` opts in to forwarding otherwise unrecognised chat messages to a local model.
pub fn run_ui_server(port: u16, ollama: bool) -> Result<(), Box<dyn std::error::Error>> {
    let addr = format!("127.0.0.1:{port}");
    let listener = TcpListener::bind(&addr)?;

    let mut token_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut token_bytes);
    let session_token = Arc::new(hex::encode(token_bytes));

    println!("================================================================");
    println!(
        "  PQVault Local UI v{} (127.0.0.1 only)",
        env!("CARGO_PKG_VERSION")
    );
    println!("================================================================");
    println!("  URL   : http://{addr}");
    println!("  Scope : Loopback only (zero external requests, session-token protected)");
    println!("  Stop  : Press Ctrl+C");
    println!();

    serve(listener, session_token, ollama)
}

fn serve(
    listener: TcpListener,
    session_token: Arc<String>,
    ollama: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let port = listener.local_addr()?.port();
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let tok = Arc::clone(&session_token);
                thread::spawn(move || {
                    let _ = handle_connection(stream, &tok, port, ollama);
                });
            }
            Err(e) => eprintln!("[ui] connection error: {e}"),
        }
    }

    Ok(())
}

/// Reads the request line and headers, up to `MAX_HEAD_BYTES`.
///
/// Reads one byte at a time on purpose: a buffered reader would also pull in the start of the
/// body, leaving passwords in a buffer that cannot be wiped.
fn read_head(stream: &mut impl Read) -> std::io::Result<String> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= MAX_HEAD_BYTES {
            return Err(ErrorKind::InvalidData.into());
        }
        stream.read_exact(&mut byte)?;
        head.push(byte[0]);
    }
    String::from_utf8(head).map_err(|_| ErrorKind::InvalidData.into())
}

/// Blocks DNS rebinding: a hostile site can point its own domain at 127.0.0.1 and become
/// same-origin with this server, but the browser still sends that domain in `Host`/`Origin`.
fn is_local_request(headers: &HashMap<String, String>, port: u16) -> bool {
    let is_local = |authority: &str| {
        ["127.0.0.1", "localhost"].iter().any(|host| {
            authority.eq_ignore_ascii_case(&format!("{host}:{port}"))
                || (port == 80 && authority.eq_ignore_ascii_case(host))
        })
    };
    headers.get("host").is_some_and(|h| is_local(h))
        && headers
            .get("origin")
            .is_none_or(|o| o.strip_prefix("http://").is_some_and(is_local))
}

fn handle_connection(
    mut stream: TcpStream,
    expected_token: &str,
    port: u16,
    ollama: bool,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(CLIENT_TIMEOUT))?;
    stream.set_write_timeout(Some(CLIENT_TIMEOUT))?;

    let head = match read_head(&mut stream) {
        Ok(head) => head,
        Err(e) if e.kind() == ErrorKind::InvalidData => {
            return write_json(&mut stream, 400, r#"{"error":"malformed request"}"#);
        }
        Err(e) => return Err(e),
    };
    let mut lines = head.split("\r\n");
    let parts: Vec<&str> = lines.next().unwrap_or("").split_whitespace().collect();
    if parts.len() < 2 {
        return write_json(&mut stream, 400, r#"{"error":"malformed request"}"#);
    }
    let method = parts[0];
    let path = parts[1].split('?').next().unwrap_or(parts[1]);
    let headers: HashMap<String, String> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();

    if !is_local_request(&headers, port) {
        return write_json(
            &mut stream,
            403,
            r#"{"error":"request did not come from the local PQVault page"}"#,
        );
    }

    if method == "GET" && (path == "/" || path == "/index.html") {
        let html = INDEX_HTML_TEMPLATE.replace("__PQV_SESSION_TOKEN__", expected_token);
        return write_html(&mut stream, &html);
    }

    if method == "GET" && path == "/api/health" {
        return write_json(
            &mut stream,
            200,
            concat!(
                r#"{"status":"ok","version":""#,
                env!("CARGO_PKG_VERSION"),
                r#"","offline":true}"#
            ),
        );
    }

    if method != "POST" {
        return write_json(&mut stream, 405, r#"{"error":"method not allowed"}"#);
    }

    // Verify per-session token on all state-changing/crypto API calls (blocks cross-origin CSRF).
    let provided_token = headers.get("x-pqvault-token").map(String::as_str);
    if provided_token != Some(expected_token) {
        return write_json(
            &mut stream,
            403,
            r#"{"error":"invalid or missing session token"}"#,
        );
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if content_len > MAX_BODY_BYTES {
        return write_json(
            &mut stream,
            413,
            r#"{"error":"file is larger than 64 MiB"}"#,
        );
    }

    let mut body = Zeroizing::new(vec![0u8; content_len]);
    if content_len > 0 {
        stream.read_exact(&mut body)?;
    }

    match dispatch_api(path, &body, ollama) {
        Ok(json) => write_json(&mut stream, 200, &json),
        Err(msg) => {
            let err_json = serde_json::json!({ "error": msg }).to_string();
            write_json(&mut stream, 400, &err_json)
        }
    }
}

fn write_html(stream: &mut TcpStream, body: &str) -> std::io::Result<()> {
    let bytes = body.as_bytes();
    let header = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n",
        bytes.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(bytes)?;
    stream.flush()
}

fn write_json(stream: &mut TcpStream, status: u16, body: &str) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        _ => "Error",
    };
    let bytes = body.as_bytes();
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n",
        bytes.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(bytes)?;
    stream.flush()
}

// ============================================================================
// JSON API Handlers (publicly testable for unit tests)
// ============================================================================

#[derive(Deserialize)]
struct EncryptFileReq {
    filename: String,
    data_b64: Zeroizing<String>,
    mode: String, // "password" | "hybrid"
    password: Option<Zeroizing<String>>,
    paranoid: Option<bool>,
    recipient_pqpub_json: Option<String>,
    armor: Option<bool>,
}

#[derive(Deserialize)]
struct DecryptFileReq {
    data_b64: String,
    password: Option<Zeroizing<String>>,
    identity_pqkey_json: Option<Zeroizing<String>>,
}

#[derive(Deserialize)]
struct InspectReq {
    data_b64: String,
}

#[derive(Deserialize)]
struct SecretEncryptReq {
    secret: Zeroizing<String>,
    mode: String, // "password" | "hybrid"
    password: Option<Zeroizing<String>>,
    paranoid: Option<bool>,
    recipient_pqpub_json: Option<String>,
}

#[derive(Deserialize)]
struct SecretDecryptReq {
    armor: String,
    password: Option<Zeroizing<String>>,
    identity_pqkey_json: Option<Zeroizing<String>>,
}

#[derive(Deserialize)]
struct MigrateReq {
    data_b64: String,
    from_password: Option<Zeroizing<String>>,
    from_identity_pqkey_json: Option<Zeroizing<String>>,
    to_mode: String, // "password" | "hybrid"
    to_password: Option<Zeroizing<String>>,
    to_paranoid: Option<bool>,
    to_recipient_pqpub_json: Option<String>,
    output_armor: Option<bool>,
}

#[derive(Deserialize)]
struct ScanEmailReq {
    raw_eml: String,
}

#[derive(Deserialize)]
struct AssistantPlanReq {
    message: String,
    attached_filename: Option<String>,
    has_session_key: Option<bool>,
    lang: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AssistantPlanResp {
    action: String,
    reply: String,
    engine: String,
}

#[derive(Serialize)]
struct KeygenResp {
    fingerprint: String,
    public_key_json: String,
    secret_key_json: Zeroizing<String>,
    suite: String,
}

// Responses that carry plaintext are structs, not `json!` values, to avoid extra copies.
#[derive(Serialize)]
struct DecryptFileResp {
    filename: String,
    payload_kind: PayloadKind,
    suite: String,
    data_b64: Zeroizing<String>,
    size_bytes: usize,
}

#[derive(Serialize)]
struct SecretDecryptResp {
    secret: Zeroizing<String>,
    suite: String,
}

fn to_json<T: Serialize>(value: &T) -> Result<Zeroizing<String>, String> {
    wipe::to_secret_json(value, false).map_err(|e| e.to_string())
}

pub fn dispatch_api(path: &str, body: &[u8], ollama: bool) -> Result<Zeroizing<String>, String> {
    match path {
        "/api/keygen" => {
            let (sk, pk) = generate_hybrid_keypair();
            let fp = pk.fingerprint().map_err(|e| e.to_string())?;
            let pk_json = serde_json::to_string_pretty(&pk).map_err(|e| e.to_string())?;
            let sk_json = sk.to_json().map_err(|e| e.to_string())?;
            let resp = KeygenResp {
                fingerprint: fp,
                public_key_json: pk_json,
                secret_key_json: sk_json,
                suite: "x25519-mlkem768-aes256gcm".into(),
            };
            to_json(&resp)
        }

        "/api/encrypt" => {
            let req: EncryptFileReq =
                serde_json::from_slice(body).map_err(|e| format!("invalid JSON: {e}"))?;
            let raw_data = Zeroizing::new(
                BASE64
                    .decode(req.data_b64.as_bytes())
                    .map_err(|e| format!("invalid base64: {e}"))?,
            );

            let envelope = if req.mode == "hybrid" {
                let pk_json = req
                    .recipient_pqpub_json
                    .as_deref()
                    .ok_or("missing recipient .pqpub public key")?;
                let pk: HybridPublicKey = serde_json::from_str(pk_json)
                    .map_err(|e| format!("invalid .pqpub JSON: {e}"))?;
                encrypt_with_public_key(&raw_data, &req.filename, PayloadKind::File, &pk)
                    .map_err(|e| e.to_string())?
            } else {
                let pass = req.password.ok_or("missing password")?;
                if pass.len() < 8 {
                    return Err("Password must be at least 8 characters".into());
                }
                let profile = if req.paranoid.unwrap_or(false) {
                    KdfProfile::Paranoid
                } else {
                    KdfProfile::Standard
                };
                encrypt_with_password(
                    &raw_data,
                    &req.filename,
                    PayloadKind::File,
                    pass.as_bytes(),
                    profile,
                )
                .map_err(|e| e.to_string())?
            };

            let (out_bytes, ext) = if req.armor.unwrap_or(false) {
                (encode_armor(&envelope).into_bytes(), "pqv.txt")
            } else {
                (envelope, "pqv")
            };

            let report = inspect_bytes(&decode_auto(&out_bytes).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;

            to_json(&serde_json::json!({
                "output_filename": format!("{}.{ext}", req.filename),
                "output_b64": BASE64.encode(&out_bytes),
                "suite": report.header.suite.to_string(),
                "total_bytes": report.total_bytes,
                "sha256": report.envelope_sha256
            }))
        }

        "/api/decrypt" => {
            let req: DecryptFileReq =
                serde_json::from_slice(body).map_err(|e| format!("invalid JSON: {e}"))?;
            let raw_in = BASE64
                .decode(req.data_b64.as_bytes())
                .map_err(|e| format!("invalid base64: {e}"))?;
            let envelope = decode_auto(&raw_in).map_err(|e| e.to_string())?;
            let info = inspect_bytes(&envelope).map_err(|e| e.to_string())?;

            let vault = match info.header.suite {
                pq_crypto::SuiteId::X25519MlKem768Aes256Gcm => {
                    let sk_json = req
                        .identity_pqkey_json
                        .as_deref()
                        .ok_or("This vault requires your Hybrid PQC `.pqkey` secret key")?;
                    let sk: HybridSecretKey = serde_json::from_str(sk_json)
                        .map_err(|e| format!("invalid .pqkey JSON: {e}"))?;
                    decrypt_with_secret_key(&envelope, &sk).map_err(|e| e.to_string())?
                }
                pq_crypto::SuiteId::Argon2idAes256Gcm => {
                    let pass = req.password.ok_or("missing password")?;
                    decrypt_with_password(&envelope, pass.as_bytes()).map_err(|e| e.to_string())?
                }
            };

            let name = if vault.metadata.name.is_empty() {
                "restored_file.bin".to_string()
            } else {
                vault.metadata.name.clone()
            };

            to_json(&DecryptFileResp {
                filename: name,
                payload_kind: vault.header.payload_kind,
                suite: vault.header.suite.to_string(),
                data_b64: Zeroizing::new(BASE64.encode(&*vault.data)),
                size_bytes: vault.data.len(),
            })
        }

        "/api/inspect" => {
            let req: InspectReq =
                serde_json::from_slice(body).map_err(|e| format!("invalid JSON: {e}"))?;
            let raw_in = BASE64
                .decode(req.data_b64.as_bytes())
                .map_err(|e| format!("invalid base64: {e}"))?;
            let envelope = decode_auto(&raw_in).map_err(|e| e.to_string())?;
            let report = inspect_bytes(&envelope).map_err(|e| e.to_string())?;

            to_json(&serde_json::json!({
                "version": report.header.version,
                "suite": report.header.suite.to_string(),
                "description": report.header.suite.human_description(),
                "status": report.header.suite.status().to_string(),
                "payload_kind": report.header.payload_kind,
                "kdf": report.header.kdf,
                "recipient_fingerprint": report.header.hybrid.as_ref().map(|h| h.recipient_fingerprint.clone()),
                "total_bytes": report.total_bytes,
                "ciphertext_bytes": report.ciphertext_bytes,
                "sha256": report.envelope_sha256
            }))
        }

        "/api/secret-encrypt" => {
            let req: SecretEncryptReq =
                serde_json::from_slice(body).map_err(|e| format!("invalid JSON: {e}"))?;
            let secret = req.secret;
            if secret.trim().is_empty() {
                return Err("Secret text cannot be empty".into());
            }

            let armor = if req.mode == "hybrid" {
                let pk_json = req
                    .recipient_pqpub_json
                    .as_deref()
                    .ok_or("missing recipient .pqpub public key")?;
                let pk: HybridPublicKey = serde_json::from_str(pk_json)
                    .map_err(|e| format!("invalid .pqpub JSON: {e}"))?;
                encrypt_secret_text_hybrid_armor(&secret, &pk).map_err(|e| e.to_string())?
            } else {
                let pass = req.password.ok_or("missing password")?;
                if pass.len() < 8 {
                    return Err("Password must be at least 8 characters".into());
                }
                let profile = if req.paranoid.unwrap_or(true) {
                    KdfProfile::Paranoid
                } else {
                    KdfProfile::Standard
                };
                encrypt_secret_text_armor(&secret, pass.as_bytes(), profile)
                    .map_err(|e| e.to_string())?
            };

            to_json(&serde_json::json!({ "armor": armor }))
        }

        "/api/secret-decrypt" => {
            let req: SecretDecryptReq =
                serde_json::from_slice(body).map_err(|e| format!("invalid JSON: {e}"))?;
            let envelope = decode_auto(req.armor.as_bytes()).map_err(|e| e.to_string())?;
            let info = inspect_bytes(&envelope).map_err(|e| e.to_string())?;

            let plaintext = match info.header.suite {
                pq_crypto::SuiteId::X25519MlKem768Aes256Gcm => {
                    let sk_json = req.identity_pqkey_json.as_deref().ok_or(
                        "This armored secret requires your Hybrid PQC `.pqkey` secret key",
                    )?;
                    let sk: HybridSecretKey = serde_json::from_str(sk_json)
                        .map_err(|e| format!("invalid .pqkey JSON: {e}"))?;
                    decrypt_secret_text_hybrid(req.armor.as_bytes(), &sk)
                        .map_err(|e| e.to_string())?
                }
                pq_crypto::SuiteId::Argon2idAes256Gcm => {
                    let pass = req.password.ok_or("missing password")?;
                    decrypt_secret_text(req.armor.as_bytes(), pass.as_bytes())
                        .map_err(|e| e.to_string())?
                }
            };

            to_json(&SecretDecryptResp {
                secret: plaintext,
                suite: info.header.suite.to_string(),
            })
        }

        "/api/migrate" => {
            let req: MigrateReq =
                serde_json::from_slice(body).map_err(|e| format!("invalid JSON: {e}"))?;
            let raw_in = BASE64
                .decode(req.data_b64.as_bytes())
                .map_err(|e| format!("invalid base64: {e}"))?;
            let envelope = decode_auto(&raw_in).map_err(|e| e.to_string())?;
            let info = inspect_bytes(&envelope).map_err(|e| e.to_string())?;

            let src_sk = match info.header.suite {
                pq_crypto::SuiteId::X25519MlKem768Aes256Gcm => {
                    let sk_json = req
                        .from_identity_pqkey_json
                        .as_deref()
                        .ok_or("Source vault requires `.pqkey` secret key")?;
                    Some(
                        serde_json::from_str::<HybridSecretKey>(sk_json)
                            .map_err(|e| format!("invalid source .pqkey JSON: {e}"))?,
                    )
                }
                pq_crypto::SuiteId::Argon2idAes256Gcm => None,
            };
            let src_pass = if src_sk.is_none() {
                Some(
                    req.from_password
                        .ok_or("Source vault requires current password")?,
                )
            } else {
                None
            };

            let dst_pk = if req.to_mode == "hybrid" {
                let pk_json = req
                    .to_recipient_pqpub_json
                    .as_deref()
                    .ok_or("Target Hybrid PQC requires `.pqpub` public key")?;
                Some(
                    serde_json::from_str::<HybridPublicKey>(pk_json)
                        .map_err(|e| format!("invalid target .pqpub JSON: {e}"))?,
                )
            } else {
                None
            };
            let dst_pass = if dst_pk.is_none() {
                let p = req.to_password.ok_or("Target password required")?;
                if p.len() < 8 {
                    return Err("New password must be at least 8 characters".into());
                }
                Some(p)
            } else {
                None
            };

            let unlock = match (&src_sk, &src_pass) {
                (Some(sk), _) => UnlockCredential::HybridSecretKey(sk),
                (None, Some(p)) => UnlockCredential::Password(p.as_bytes()),
                _ => unreachable!(),
            };
            let target = match (&dst_pk, &dst_pass) {
                (Some(pk), _) => TargetCredential::HybridPublicKey(pk),
                (None, Some(p)) => TargetCredential::Password {
                    password: p.as_bytes(),
                    profile: if req.to_paranoid.unwrap_or(true) {
                        KdfProfile::Paranoid
                    } else {
                        KdfProfile::Standard
                    },
                },
                _ => unreachable!(),
            };

            let (upgraded, report) =
                migrate_bytes(&raw_in, unlock, target, req.output_armor.unwrap_or(false))
                    .map_err(|e| e.to_string())?;

            to_json(&serde_json::json!({
                "from_suite": report.from_suite.to_string(),
                "to_suite": report.to_suite.to_string(),
                "output_b64": BASE64.encode(&upgraded),
                "total_bytes": upgraded.len()
            }))
        }

        "/api/guard/check" => {
            let report = run_preflight_check(None);
            to_json(&report)
        }

        "/api/guard/scan-email" => {
            let req: ScanEmailReq =
                serde_json::from_slice(body).map_err(|e| format!("invalid JSON: {e}"))?;
            let report = scan_eml_str(&req.raw_eml);
            to_json(&report)
        }

        "/api/assistant/status" => {
            let ollama_model = ollama.then(detect_local_ollama_model).flatten();
            to_json(&serde_json::json!({
                "offline": true,
                "engine": if let Some(ref m) = ollama_model {
                    format!("ollama:{m}")
                } else {
                    "local".to_string()
                },
                "ollama_available": ollama_model.is_some(),
                "ollama_model": ollama_model
            }))
        }

        "/api/assistant/plan" => {
            let req: AssistantPlanReq =
                serde_json::from_slice(body).map_err(|e| format!("invalid JSON: {e}"))?;
            let plan = plan_assistant_turn(&req, |r| {
                if !ollama {
                    return None;
                }
                try_ollama_plan(&detect_local_ollama_model()?, r)
            });
            to_json(&plan)
        }

        _ => Err(format!("unknown API endpoint: {path}")),
    }
}

/// Checks if a local Ollama instance is listening on `127.0.0.1:11434` (strictly loopback,
/// fast 250ms timeout) and returns the first model that runs on this machine.
fn detect_local_ollama_model() -> Option<String> {
    let addr: SocketAddr = "127.0.0.1:11434".parse().ok()?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(250)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));

    let req = "GET /api/tags HTTP/1.1\r\nHost: 127.0.0.1:11434\r\nConnection: close\r\n\r\n";
    stream.write_all(req.as_bytes()).ok()?;

    let mut resp = String::new();
    stream.read_to_string(&mut resp).ok()?;
    let body = resp.split("\r\n\r\n").nth(1)?;
    let parsed: serde_json::Value = serde_json::from_str(body).ok()?;
    pick_local_model(&parsed)
}

/// Picks the first model that runs locally. Ollama also lists cloud models, which would
/// relay the prompt to a remote server.
fn pick_local_model(tags: &serde_json::Value) -> Option<String> {
    tags["models"].as_array()?.iter().find_map(|m| {
        let name = m["name"].as_str()?;
        let is_remote = ["remote_host", "remote_model"]
            .iter()
            .any(|k| m[*k].as_str().is_some_and(|v| !v.is_empty()));
        let tag = name.rsplit(':').next().unwrap_or(name);
        (!is_remote && !tag.to_ascii_lowercase().ends_with("cloud")).then(|| name.to_string())
    })
}

/// Heuristic: could this message contain a seed phrase, password, or key?
/// Errs on the side of "yes"; the only cost is a built-in reply instead of a model reply.
fn may_contain_secret(message: &str) -> bool {
    // BIP-39 words are 3-8 ASCII letters. Numbering and punctuation between them is ignored.
    let mut run = 0;
    for word in message
        .split(|c: char| !c.is_alphabetic())
        .filter(|w| !w.is_empty())
    {
        let seed_like = (3..=8).contains(&word.len()) && word.is_ascii();
        run = if seed_like { run + 1 } else { 0 };
        if run >= 6 {
            return true;
        }
    }

    // Passwords, hex keys, Base64: a long token, or one mixing letters with digits/symbols.
    message.split_whitespace().any(|token| {
        let token = token.trim_matches(|c: char| c.is_ascii_punctuation());
        let len = token.chars().count();
        len >= 24
            || (len >= 6
                && token.chars().any(char::is_alphabetic)
                && token
                    .chars()
                    .any(|c| !c.is_alphabetic() && c != '\'' && c != '-'))
    })
}

/// Queries local Ollama (`127.0.0.1:11434/api/generate`) purely for intent classification
/// and natural reply phrasing. Receives the user's chat message, so callers must go through
/// `plan_assistant_turn`, which withholds messages that may contain a secret.
fn try_ollama_plan(model: &str, req: &AssistantPlanReq) -> Option<AssistantPlanResp> {
    let addr: SocketAddr = "127.0.0.1:11434".parse().ok()?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(300)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(12)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    let lang = req.lang.as_deref().unwrap_or("en");
    let attached = req.attached_filename.is_some();
    let has_key = req.has_session_key.unwrap_or(false);

    let prompt = format!(
        "You are PQVault's 100% offline local assistant. Classify the user's intent into ONE exact action from: \
         encrypt_hybrid, encrypt_password, encrypt_choose, decrypt, inspect, cold_wallet_encrypt, cold_wallet_decrypt, \
         keygen, migrate, guard_host, guard_email, guard_email_demo, help, chat.\n\
         Respond ONLY with valid JSON: {{\"action\":\"<one_action>\",\"reply\":\"<short friendly 1-2 sentence reply in {lang}>\"}}.\n\
         Context: attached_file={attached}, has_session_key={has_key}.\n\
         User message: {}",
        req.message
    );

    let payload = serde_json::json!({
        "model": model,
        "prompt": prompt,
        "format": "json",
        "stream": false
    })
    .to_string();

    let http_req = format!(
        "POST /api/generate HTTP/1.1\r\nHost: 127.0.0.1:11434\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        payload.len(),
        payload
    );
    stream.write_all(http_req.as_bytes()).ok()?;

    let mut raw = String::new();
    stream.read_to_string(&mut raw).ok()?;
    let body = raw.split("\r\n\r\n").nth(1)?;
    let outer: serde_json::Value = serde_json::from_str(body).ok()?;
    let inner_str = outer.get("response")?.as_str()?;
    let inner: serde_json::Value = serde_json::from_str(inner_str).ok()?;
    let action = inner.get("action")?.as_str()?.to_string();
    let reply = inner.get("reply")?.as_str()?.to_string();

    const VALID_ACTIONS: &[&str] = &[
        "encrypt_hybrid",
        "encrypt_password",
        "encrypt_choose",
        "decrypt",
        "inspect",
        "cold_wallet_encrypt",
        "cold_wallet_decrypt",
        "keygen",
        "migrate",
        "guard_host",
        "guard_email",
        "guard_email_demo",
        "help",
        "chat",
    ];
    if !VALID_ACTIONS.contains(&action.as_str()) {
        return None;
    }

    Some(AssistantPlanResp {
        action,
        reply,
        engine: format!("ollama:{model}"),
    })
}

/// Routes locally first. `ask_model` only sees messages the local router did not understand
/// and that do not look like they contain a secret.
fn plan_assistant_turn(
    req: &AssistantPlanReq,
    ask_model: impl FnOnce(&AssistantPlanReq) -> Option<AssistantPlanResp>,
) -> AssistantPlanResp {
    // Fast-path exact ASCII armor paste detection — never send encrypted armor blocks to an LLM.
    if req
        .message
        .contains("-----BEGIN PQVAULT ENCRYPTED DATA-----")
    {
        let is_en = req.lang.as_deref() != Some("tr");
        return AssistantPlanResp {
            action: "cold_wallet_decrypt".into(),
            reply: if is_en {
                "Detected an armored PQVault block. Enter your password or secret key below to unlock it. The text is not written to disk.".into()
            } else {
                "Zırhlı bir PQVault bloğu algıladım. Aşağıdan parolanı veya gizli anahtarını girerek açabilirsin. Metin diske yazılmaz.".into()
            },
            engine: "local".into(),
        };
    }

    let local = plan_intent_local(req);
    if local.action != "help" || may_contain_secret(&req.message) {
        return local;
    }
    ask_model(req).unwrap_or(local)
}

pub(crate) const LOST_ACCESS_EN: &str = "PQVault has no way to recover a lost key or password, and a new key cannot open your old files. What you can try:\n• Lost key file: look for files ending in `.pqkey` in your Downloads folder, backups and USB sticks.\n• Forgotten password: try the ones you may have used. There is no limit on attempts.\n• If you still have the original file, lock it again with a new key or password.\nKeep the locked file in case you find the key later.";

/// Whether a lowercased message is about a lost key or a forgotten password.
pub(crate) fn asks_about_lost_access(lower: &str) -> bool {
    let lost = [
        "lost",
        "lose",
        "forgot",
        "forget",
        "can't find",
        "cannot find",
        "missing",
        "deleted",
        "kaybet",
        "kaybol",
        "unuttu",
        "sildim",
        "bulamıyorum",
        "bulamiyorum",
    ];
    let secret = [
        "key",
        "password",
        "passphrase",
        "anahtar",
        "parola",
        "şifre",
        "sifre",
    ];
    let without_files = lower.replace("şifreli", "").replace("sifreli", "");
    lost.iter().any(|w| lower.contains(w)) && secret.iter().any(|w| without_files.contains(w))
}

/// Deterministic, zero-dependency, 100% offline Turkish & English natural intent router.
fn plan_intent_local(req: &AssistantPlanReq) -> AssistantPlanResp {
    let lower = req.message.to_lowercase();
    let is_en = req.lang.as_deref() != Some("tr");
    let attached_lower = req
        .attached_filename
        .as_deref()
        .unwrap_or("")
        .to_lowercase();

    let words: Vec<&str> = lower.split(|c: char| !c.is_alphanumeric()).collect();

    // 0. Must come first: offering a new key here would suggest that it can open the old files.
    if asks_about_lost_access(&lower) {
        return AssistantPlanResp {
            action: "lost_access".into(),
            reply: if is_en {
                LOST_ACCESS_EN.into()
            } else {
                "PQVault kaybolan bir anahtarı veya parolayı geri getiremez, yeni bir anahtar da eski dosyalarını açmaz. Şunları deneyebilirsin:\n• Anahtar dosyan kaybolduysa: İndirilenler klasöründe, yedeklerinde ve USB belleklerinde `.pqkey` ile biten dosyaları ara.\n• Parolanı unuttuysan: kullanmış olabileceğin parolaları dene. Deneme sınırı yok.\n• Asıl dosya hâlâ sendeyse onu yeni bir anahtar veya parolayla tekrar kilitle.\nAnahtarı sonra bulabilirsin, bu yüzden kilitli dosyayı silme.".into()
            },
            engine: "local".into(),
        };
    }

    let wants_encrypt = lower.contains("şifrele")
        || lower.contains("sifrele")
        || lower.contains("kilitle")
        || lower.contains("gizle")
        || lower.contains("koru")
        || lower.contains("sakla")
        || lower.contains("mühürle")
        || lower.contains("muhurle")
        || lower.contains("encrypt")
        || lower.contains("lock")
        || lower.contains("seal")
        || lower.contains("hide")
        || lower.contains("protect")
        || lower.contains("secure my")
        || lower.contains("secure a")
        || lower.contains("secure the")
        || lower.contains("password on")
        || lower.contains("parola koy")
        || lower.contains("şifre koy")
        || lower.contains("sifre koy");

    let wants_decrypt = lower.contains("çöz")
        || lower.contains("coz")
        || lower.contains("aç")
        || words.contains(&"ac")
        || (words.contains(&"pqv") && !wants_encrypt)
        || lower.contains("decrypt")
        || lower.contains("unlock")
        || lower.contains("open");

    let wants_pqc = lower.contains("kuantum")
        || lower.contains("quantum")
        || lower.contains("hibrit")
        || lower.contains("hybrid")
        || lower.contains("ml-kem")
        || lower.contains("pqc");

    let wants_pass = lower.contains("parola")
        || lower.contains("şifre ile")
        || lower.contains("sifre ile")
        || lower.contains("password")
        || lower.contains("passphrase");

    // 1. Cold wallet / seed phrase
    if lower.contains("cüzdan")
        || lower.contains("cuzdan")
        || lower.contains("wallet")
        || lower.contains("seed")
        || lower.contains("kelime")
        || lower.contains("kurtarma")
        || (!is_en && lower.contains("not"))
        || lower.contains("note")
    {
        if wants_decrypt {
            return AssistantPlanResp {
                action: "cold_wallet_decrypt".into(),
                reply: if is_en {
                    "Paste your ASCII Armor block below and I will unlock it. The text is not written to disk.".into()
                } else {
                    "Zırhlı metnini aşağıya yapıştır, diske tek bir bayt yazmadan RAM içinde açayım.".into()
                },
                engine: "local".into(),
            };
        }
        return AssistantPlanResp {
            action: "cold_wallet_encrypt".into(),
            reply: if is_en {
                "Let's seal your cold-wallet seed phrase or secret note into printable ASCII Armor. Plaintext never touches disk.".into()
            } else {
                "Soğuk cüzdan kurtarma kelimelerini veya gizli notunu yazdırılabilir ASCII Armor ile mühürleyelim. Düz metin diske hiç yazılmaz.".into()
            },
            engine: "local".into(),
        };
    }

    // 2. Email / phishing scan
    if attached_lower.ends_with(".eml")
        || lower.contains("mail")
        || lower.contains("eposta")
        || lower.contains("e-posta")
        || lower.contains("eml")
        || lower.contains("phish")
        || lower.contains("sahte")
        || lower.contains("oltalama")
    {
        if lower.contains("örnek")
            || lower.contains("ornek")
            || lower.contains("demo")
            || lower.contains("test")
            || lower.contains("sample")
        {
            return AssistantPlanResp {
                action: "guard_email_demo".into(),
                reply: if is_en {
                    "Running an offline phishing analysis on a sample spoofed bank email right now."
                        .into()
                } else {
                    "Örnek bir sahte banka e-postasını çevrimdışı analiz ediyorum.".into()
                },
                engine: "local".into(),
            };
        }
        return AssistantPlanResp {
            action: "guard_email".into(),
            reply: if is_en {
                "Analyzing the email offline for SPF/DKIM/DMARC spoofing, dangerous attachments, and raw IP links.".into()
            } else {
                "E-postayı SPF/DKIM/DMARC sahteciliği, tehlikeli ekler ve şüpheli linkler için çevrimdışı tarıyorum.".into()
            },
            engine: "local".into(),
        };
    }

    // 3. Host pre-flight check / virus / spyware check
    if lower.contains("sistem")
        || lower.contains("bilgisayar")
        || lower.contains("virüs")
        || lower.contains("virus")
        || lower.contains("dinle")
        || lower.contains("şüpheli")
        || lower.contains("supheli")
        || lower.contains("ortam")
        || lower.contains("guard")
        || lower.contains("host")
        || lower.contains("tara")
        || ((lower.contains("computer") || lower.contains("scan"))
            && !wants_encrypt
            && !wants_decrypt)
    {
        return AssistantPlanResp {
            action: "guard_host".into(),
            reply: if is_en {
                "Running a local pre-flight host check across running processes and runtime injection variables.".into()
            } else {
                "Bilgisayarındaki çalışan süreçleri ve şüpheli enjeksiyon değişkenlerini şimdi çevrimdışı tarıyorum.".into()
            },
            engine: "local".into(),
        };
    }

    // 4. Crypto-agile migrate / upgrade
    if lower.contains("yükselt")
        || lower.contains("yukselt")
        || lower.contains("migrate")
        || lower.contains("upgrade")
        || lower.contains("taşı")
        || lower.contains("tasi")
    {
        return AssistantPlanResp {
            action: "migrate".into(),
            reply: if is_en {
                "Let's upgrade your existing `.pqv` vault purely in RAM to Hybrid Post-Quantum (`X25519 + ML-KEM-768`) or Paranoid Argon2id.".into()
            } else {
                "Eski `.pqv` kasanı diske düz metin yazmadan doğrudan RAM içinde Hibrit Post-Kuantum (`X25519 + ML-KEM-768`) standardına yükseltelim.".into()
            },
            engine: "local".into(),
        };
    }

    // 5. Inspect
    if lower.contains("incele") || lower.contains("inspect") || lower.contains("hangi algoritma") {
        return AssistantPlanResp {
            action: "inspect".into(),
            reply: if is_en {
                "Inspecting the `.pqv` header and cipher suite without needing any password.".into()
            } else {
                "`.pqv` dosyasının başlığını ve kriptografik durumunu parola gerekmeden inceliyorum.".into()
            },
            engine: "local".into(),
        };
    }

    // 6. Key generation
    let wants_new_key = lower.contains("key")
        && ["generate", "create", "make", "new"]
            .iter()
            .any(|verb| lower.contains(verb));
    if (lower.contains("anahtar")
        || lower.contains("keygen")
        || lower.contains("keypair")
        || wants_new_key)
        && !wants_encrypt
        && !wants_decrypt
    {
        return AssistantPlanResp {
            action: "keygen".into(),
            reply: if is_en {
                "Generating a fresh Hybrid Post-Quantum (`X25519 + ML-KEM-768`, NIST FIPS 203) keypair for this session.".into()
            } else {
                "Hemen taze bir Hibrit Post-Kuantum (`X25519 + ML-KEM-768`, NIST FIPS 203) anahtar çifti üretip bu oturuma hazırlıyorum.".into()
            },
            engine: "local".into(),
        };
    }

    // 7. Decrypt `.pqv`
    if wants_decrypt || attached_lower.ends_with(".pqv") || attached_lower.ends_with(".pqv.txt") {
        return AssistantPlanResp {
            action: "decrypt".into(),
            reply: if is_en {
                "Let's unlock your encrypted `.pqv` file cleanly in RAM and restore the original file.".into()
            } else {
                "Şifreli `.pqv` dosyanı inceleyip orijinal adıyla geri açalım.".into()
            },
            engine: "local".into(),
        };
    }

    // 8. Encrypt file (Hybrid vs Password vs Ask inline)
    if wants_encrypt || !attached_lower.is_empty() {
        if wants_pqc && !wants_pass {
            return AssistantPlanResp {
                action: "encrypt_hybrid".into(),
                reply: if is_en {
                    "Sealing with Hybrid Post-Quantum (`X25519 + ML-KEM-768 + AES-256-GCM`). If you don't have a key yet, I'll generate one automatically.".into()
                } else {
                    "Hibrit Post-Kuantum (`X25519 + ML-KEM-768 + AES-256-GCM`) ile mühürlüyorum — anahtarın yoksa ben otomatik üretip sana teslim edeceğim.".into()
                },
                engine: "local".into(),
            };
        }
        if wants_pass {
            return AssistantPlanResp {
                action: "encrypt_password".into(),
                reply: if is_en {
                    "Let's seal your file with Paranoid Argon2id + AES-256-GCM. Enter a password below or generate one in 1 click.".into()
                } else {
                    "Dosyanı Paranoid Argon2id + AES-256-GCM ile kilitleyelim. Aşağıya parolanı gir veya tek tıkla güçlü parola üret.".into()
                },
                engine: "local".into(),
            };
        }
        return AssistantPlanResp {
            action: "encrypt_choose".into(),
            reply: if is_en {
                "How would you like me to seal your file? Pick Hybrid Post-Quantum (zero password needed, auto-key) or Password mode:".into()
            } else {
                "Dosyanı hangi yöntemle mühürlememi istersin? Aşağıdan seçmen yeterli, gerisini ben hallediyorum:".into()
            },
            engine: "local".into(),
        };
    }

    // 9. Greeting / help fallback
    AssistantPlanResp {
        action: "help".into(),
        reply: if is_en {
            "I'm PQVault's built-in assistant. Tell me what you need: \"lock a file before I upload it to the cloud\", \"protect my cold wallet\", \"unlock my .pqv file\", \"scan my computer\", or \"test a phishing email\".".into()
        } else {
            "Ben PQVault'un yerleşik asistanıyım. Ne yapmak istediğini yazabilirsin:\n• \"Buluta koymadan önce dosyamı kilitle\"\n• \"Soğuk cüzdanımı saklamak istiyorum\"\n• \"Şifreli dosyamı aç\" veya \"yükselt\"\n• \"Bilgisayarımda şüpheli bir şey var mı?\"\n• \"Örnek sahte mail tara\"".into()
        },
        engine: "local".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ui_api_keygen_encrypt_inspect_decrypt_hybrid_flow() {
        let kp_str = dispatch_api("/api/keygen", b"{}", false).unwrap();
        let kp: serde_json::Value = serde_json::from_str(&kp_str).unwrap();
        let pk_json = kp["public_key_json"].as_str().unwrap();
        let sk_json = kp["secret_key_json"].as_str().unwrap();
        let fp = kp["fingerprint"].as_str().unwrap();
        assert_eq!(fp.len(), 39);

        let enc_req = serde_json::json!({
            "filename": "wallet_backup.txt",
            "data_b64": BASE64.encode(b"my-cold-wallet-secret-2026"),
            "mode": "hybrid",
            "recipient_pqpub_json": pk_json
        });
        let enc_str = dispatch_api("/api/encrypt", enc_req.to_string().as_bytes(), false).unwrap();
        let enc: serde_json::Value = serde_json::from_str(&enc_str).unwrap();
        assert_eq!(enc["suite"].as_str().unwrap(), "x25519-mlkem768-aes256gcm");
        let pqv_b64 = enc["output_b64"].as_str().unwrap();

        let dec_req = serde_json::json!({
            "data_b64": pqv_b64,
            "identity_pqkey_json": sk_json
        });
        let dec_str = dispatch_api("/api/decrypt", dec_req.to_string().as_bytes(), false).unwrap();
        let dec: serde_json::Value = serde_json::from_str(&dec_str).unwrap();
        assert_eq!(dec["filename"].as_str().unwrap(), "wallet_backup.txt");
        let restored = BASE64
            .decode(dec["data_b64"].as_str().unwrap().as_bytes())
            .unwrap();
        assert_eq!(restored, b"my-cold-wallet-secret-2026");
    }

    #[test]
    fn test_ui_api_guard_endpoints() {
        let host_str = dispatch_api("/api/guard/check", b"{}", false).unwrap();
        let host: serde_json::Value = serde_json::from_str(&host_str).unwrap();
        assert!(host.get("risk_level").is_some());

        let eml_req = serde_json::json!({
            "raw_eml": "From: a@bank.com\r\nReply-To: b@evil.xyz\r\nAuthentication-Results: spf=fail; dmarc=fail\r\n\r\nClick http://1.2.3.4/login"
        });
        let eml_str = dispatch_api(
            "/api/guard/scan-email",
            eml_req.to_string().as_bytes(),
            false,
        )
        .unwrap();
        let eml: serde_json::Value = serde_json::from_str(&eml_str).unwrap();
        assert!(eml["risk_score"].as_u64().unwrap() >= 70);
    }

    #[test]
    fn test_english_requests_reach_the_right_card() {
        for (message, action) in [
            // Sent by the four cards on the start screen.
            ("I want to encrypt a file", "encrypt_choose"),
            ("I want to decrypt my .pqv file", "decrypt"),
            ("I want to protect my cold wallet", "cold_wallet_encrypt"),
            ("Scan my computer", "guard_host"),
            ("scan email", "guard_email"),
            ("lock my file", "encrypt_choose"),
            ("hide my photos", "encrypt_choose"),
            (
                "protect a file before uploading to google drive",
                "encrypt_choose",
            ),
            ("put a password on this pdf", "encrypt_password"),
            ("encrypt a folder", "encrypt_choose"),
            ("i want to secure my documents", "encrypt_choose"),
            ("encrypt a file on my mac please", "encrypt_choose"),
            ("open my file", "decrypt"),
            ("i can not open my file", "decrypt"),
            ("i have a pqv file", "decrypt"),
            ("i forgot my password", "lost_access"),
            ("i lost my key", "lost_access"),
            ("i lost my key, generate a new one", "lost_access"),
            ("how does pqvault work", "help"),
            ("generate key", "keygen"),
            ("create a new key pair", "keygen"),
            ("encrypt a file on my computer", "encrypt_choose"),
            ("encrypt with a new key", "encrypt_choose"),
            ("decrypt a file on my computer", "decrypt"),
            ("hello", "help"),
        ] {
            let body = serde_json::json!({
                "message": message, "attached_filename": null, "has_session_key": false, "lang": "en"
            });
            let resp = dispatch_api("/api/assistant/plan", body.to_string().as_bytes(), false);
            let plan: serde_json::Value = serde_json::from_str(&resp.unwrap()).unwrap();
            assert_eq!(plan["action"], action, "{message}");
        }
    }

    #[test]
    fn test_turkish_requests_reach_the_right_card() {
        for (message, action) in [
            ("Dosya şifrelemek istiyorum", "encrypt_choose"),
            ("Şifreli .pqv dosyamı açmak istiyorum", "decrypt"),
            ("Soğuk cüzdanımı saklamak istiyorum", "cold_wallet_encrypt"),
            ("Bilgisayarımı kontrol et", "guard_host"),
            ("buluta koymadan önce dosyamı kilitle", "encrypt_choose"),
            ("fotoğraflarımı gizlemek istiyorum", "encrypt_choose"),
            ("klasör şifrelemek istiyorum", "encrypt_choose"),
            ("bu pdf'e parola koy", "encrypt_password"),
            ("dosyamı aç", "decrypt"),
            ("şifreyi çöz", "decrypt"),
            ("pqv dosyam var ne yapacağım", "decrypt"),
            ("anahtar üret", "keygen"),
            ("anahtarımı kaybettim", "lost_access"),
            ("şifremi unuttum", "lost_access"),
            ("merhaba", "help"),
        ] {
            let body = serde_json::json!({
                "message": message, "attached_filename": null, "has_session_key": false, "lang": "tr"
            });
            let resp = dispatch_api("/api/assistant/plan", body.to_string().as_bytes(), false);
            let plan: serde_json::Value = serde_json::from_str(&resp.unwrap()).unwrap();
            assert_eq!(plan["action"], action, "{message}");
        }
    }

    #[test]
    fn test_ui_api_assistant_local_intent_routing() {
        let req1 = serde_json::json!({
            "message": "bu fotoğrafı kuantum güvenliğiyle şifrele",
            "attached_filename": "tatil.jpg",
            "lang": "tr"
        });
        let resp1: AssistantPlanResp = serde_json::from_str(
            &dispatch_api("/api/assistant/plan", req1.to_string().as_bytes(), false).unwrap(),
        )
        .unwrap();
        assert_eq!(resp1.action, "encrypt_hybrid");

        let req2 = serde_json::json!({
            "message": "soğuk cüzdanımı korumak istiyorum",
            "lang": "tr"
        });
        let resp2: AssistantPlanResp = serde_json::from_str(
            &dispatch_api("/api/assistant/plan", req2.to_string().as_bytes(), false).unwrap(),
        )
        .unwrap();
        assert_eq!(resp2.action, "cold_wallet_encrypt");

        let req3 = serde_json::json!({
            "message": "bilgisayarımda virüs veya şüpheli bir şey var mı",
            "lang": "tr"
        });
        let resp3: AssistantPlanResp = serde_json::from_str(
            &dispatch_api("/api/assistant/plan", req3.to_string().as_bytes(), false).unwrap(),
        )
        .unwrap();
        assert_eq!(resp3.action, "guard_host");
    }

    const SEED: &str = "abandon ability able about above absent absorb abstract";

    fn plan_with_spy(message: &str) -> (AssistantPlanResp, bool) {
        let req = AssistantPlanReq {
            message: message.into(),
            attached_filename: None,
            has_session_key: None,
            lang: Some("tr".into()),
        };
        let mut asked = false;
        let resp = plan_assistant_turn(&req, |_| {
            asked = true;
            Some(AssistantPlanResp {
                action: "chat".into(),
                reply: "model".into(),
                engine: "ollama:test".into(),
            })
        });
        (resp, asked)
    }

    #[test]
    fn test_secrets_never_reach_the_model() {
        let numbered: String = SEED
            .split(' ')
            .enumerate()
            .map(|(i, w)| format!("{}. {w}\n", i + 1))
            .collect();
        for msg in [
            SEED.to_string(),
            SEED.to_uppercase(),
            SEED.replace(' ', ", "),
            numbered,
            format!("seed phrase sakla: {SEED}"),
            "hunter2!".into(),
            "Tr0ub4dor&3".into(),
            "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318".into(),
        ] {
            let (resp, asked) = plan_with_spy(&msg);
            assert!(!asked, "message was sent to the model: {msg}");
            assert_eq!(resp.engine, "local");
        }
    }

    #[test]
    fn test_model_only_used_when_local_router_has_no_answer() {
        assert!(!plan_with_spy("bu dosyayı şifrele").1);
        let (resp, asked) = plan_with_spy("merhaba, nasılsın?");
        assert!(asked);
        assert_eq!(resp.engine, "ollama:test");
    }

    #[test]
    fn test_cloud_models_are_never_picked() {
        let tags = serde_json::json!({"models": [
            {"name": "glm-4.6:cloud"},
            {"name": "gpt-oss:120b-cloud"},
            {"name": "renamed:latest", "remote_host": "https://ollama.com:443"},
            {"name": "llama3.2:3b"}
        ]});
        assert_eq!(pick_local_model(&tags).as_deref(), Some("llama3.2:3b"));
        let only_cloud = serde_json::json!({"models": [{"name": "glm-4.6:cloud"}]});
        assert_eq!(pick_local_model(&only_cloud), None);
    }

    #[test]
    fn test_ollama_is_reported_off_unless_enabled() {
        let status = dispatch_api("/api/assistant/status", b"{}", false).unwrap();
        let status: serde_json::Value = serde_json::from_str(&status).unwrap();
        assert_eq!(status["ollama_available"], false);
        assert_eq!(status["engine"], "local");
    }

    /// Sends one raw request to a real server and returns the whole response.
    fn send(port: u16, request: &str) -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        // The server may answer and close before an oversized request is fully sent.
        let _ = stream.write_all(request.as_bytes());
        let mut response = Vec::new();
        let _ = stream.read_to_end(&mut response);
        String::from_utf8_lossy(&response).into_owned()
    }

    fn start_server() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            let _ = serve(listener, Arc::new("test-token".into()), false);
        });
        port
    }

    #[test]
    fn test_foreign_host_or_origin_cannot_read_token_or_call_api() {
        let port = start_server();
        for host in [
            format!("Host: evil.example:{port}\r\n"),
            format!("Host: 127.0.0.1.evil.example:{port}\r\n"),
            "Host: 127.0.0.1:1\r\n".into(),
            "Host: 127.0.0.1\r\n".into(),
            String::new(),
        ] {
            let resp = send(port, &format!("GET / HTTP/1.1\r\n{host}\r\n"));
            assert!(resp.starts_with("HTTP/1.1 403"), "{host:?} -> {resp}");
            assert!(!resp.contains("test-token"));
        }
        for origin in [format!("http://evil.example:{port}"), "null".into()] {
            let resp = send(
                port,
                &format!(
                    "POST /api/assistant/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
                     Origin: {origin}\r\nX-PQVault-Token: test-token\r\n\r\n"
                ),
            );
            assert!(resp.starts_with("HTTP/1.1 403"), "{origin} -> {resp}");
        }
    }

    #[test]
    fn test_local_page_still_works() {
        let port = start_server();
        for host in ["127.0.0.1", "localhost", "LOCALHOST"] {
            let page = send(
                port,
                &format!("GET / HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n"),
            );
            assert!(page.starts_with("HTTP/1.1 200"));
            assert!(page.contains("test-token"));
        }
        let origin = format!("Origin: http://127.0.0.1:{port}\r\n");
        for (token, status) in [("test-token", "200"), ("wrong", "403")] {
            let resp = send(
                port,
                &format!(
                    "POST /api/assistant/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{origin}\
                     X-PQVault-Token: {token}\r\nContent-Length: 2\r\n\r\n{{}}"
                ),
            );
            assert!(resp.starts_with(&format!("HTTP/1.1 {status}")), "{resp}");
        }
    }

    #[test]
    fn test_request_head_size_is_limited() {
        let mut endless = std::io::repeat(b'A');
        let err = read_head(&mut endless).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }
}
