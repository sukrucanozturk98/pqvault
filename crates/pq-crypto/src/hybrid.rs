use std::fs;
use std::path::Path;

use aes_gcm::{
    Aes256Gcm, Key, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use hkdf::Hkdf;
use ml_kem::{
    Ciphertext, Encoded, EncodedSizeUser, KemCore, MlKem768, MlKem768Params,
    kem::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey},
};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Result, VaultError};
use crate::format::{
    FORMAT_VERSION, HybridHeaderParams, InnerMetadata, PayloadKind, VaultHeader, encode_header_aad,
    pack_inner_payload, parse_envelope, unpack_inner_payload,
};
use crate::fsutil::write_new_file;
use crate::password::DecryptedVault;
use crate::suite::SuiteId;
use crate::wipe::to_secret_json;

const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const HKDF_DOMAIN: &[u8] = b"pqvault-v1-x25519-mlkem768-aes256gcm";

/// Shareable hybrid Post-Quantum public key (`X25519` + `ML-KEM-768`).
///
/// Safe to share publicly (e.g., `.pqpub` file). Anyone can encrypt data to this key,
/// but only the matching `HybridSecretKey` can decrypt it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridPublicKey {
    pub version: u16,
    pub suite: SuiteId,
    pub x25519_pk_b64: String,
    pub mlkem768_ek_b64: String,
}

/// Private hybrid Post-Quantum secret key (`X25519` + `ML-KEM-768`).
///
/// Keep strictly secret (`.pqkey` file, saved with `0600` permissions on Unix).
/// The secret fields are wiped from RAM on drop.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct HybridSecretKey {
    #[zeroize(skip)]
    pub version: u16,
    #[zeroize(skip)]
    pub suite: SuiteId,
    pub x25519_sk_b64: String,
    pub mlkem768_dk_b64: String,
    #[zeroize(skip)]
    pub public_key: HybridPublicKey,
}

impl HybridPublicKey {
    /// Computes a short, human-verifiable out-of-band fingerprint (`XXXX-XXXX-XXXX`)
    /// so two parties can confirm they have the authentic public key.
    pub fn fingerprint(&self) -> Result<String> {
        let (x_bytes, ml_bytes) = self.decode_raw()?;
        let mut hasher = Sha256::new();
        hasher.update(b"pqvault-pk-v1");
        hasher.update(x_bytes);
        hasher.update(&ml_bytes);
        let digest = hasher.finalize();
        let hex_str = hex::encode_upper(&digest[..6]);
        Ok(format!(
            "{}-{}-{}",
            &hex_str[0..4],
            &hex_str[4..8],
            &hex_str[8..12]
        ))
    }

    pub fn decode_raw(&self) -> Result<([u8; 32], Vec<u8>)> {
        let x_vec = BASE64
            .decode(self.x25519_pk_b64.as_bytes())
            .map_err(|e| VaultError::InvalidFormat(format!("invalid x25519 public key: {e}")))?;
        let x_arr: [u8; 32] = x_vec
            .try_into()
            .map_err(|_| VaultError::InvalidFormat("x25519 public key must be 32 bytes".into()))?;

        let ml_vec = BASE64
            .decode(self.mlkem768_ek_b64.as_bytes())
            .map_err(|e| {
                VaultError::InvalidFormat(format!("invalid ml-kem-768 public key: {e}"))
            })?;

        Ok((x_arr, ml_vec))
    }

    /// Saves the public key. Fails with `AlreadyExists` instead of overwriting.
    pub fn save_to_file(&self, path: &Path) -> Result<()> {
        let json = serde_json::to_string_pretty(self).map_err(|e| {
            VaultError::InvalidFormat(format!("failed to serialize public key: {e}"))
        })?;
        write_new_file(path, json.as_bytes(), 0o644)
    }

    pub fn load_from_file(path: &Path) -> Result<Self> {
        let data = fs::read_to_string(path)?;
        let pk: Self = serde_json::from_str(&data)
            .map_err(|e| VaultError::InvalidFormat(format!("invalid .pqpub file: {e}")))?;
        if pk.suite != SuiteId::X25519MlKem768Aes256Gcm {
            return Err(VaultError::UnsupportedSuite(pk.suite.to_string()));
        }
        Ok(pk)
    }
}

impl HybridSecretKey {
    pub fn fingerprint(&self) -> Result<String> {
        self.public_key.fingerprint()
    }

    /// Serializes to the `.pqkey` JSON format, in a string that is wiped on drop.
    pub fn to_json(&self) -> Result<Zeroizing<String>> {
        to_secret_json(self, true)
    }

    /// Saves the secret key, created with `0600` permissions on Unix.
    /// Fails with `AlreadyExists` instead of overwriting: a lost key means lost vaults.
    pub fn save_to_file(&self, path: &Path) -> Result<()> {
        write_new_file(path, self.to_json()?.as_bytes(), 0o600)
    }

    pub fn load_from_file(path: &Path) -> Result<Self> {
        let data = Zeroizing::new(fs::read_to_string(path)?);
        let sk: Self = serde_json::from_str(&data)
            .map_err(|e| VaultError::InvalidFormat(format!("invalid .pqkey file: {e}")))?;
        if sk.suite != SuiteId::X25519MlKem768Aes256Gcm {
            return Err(VaultError::UnsupportedSuite(sk.suite.to_string()));
        }
        Ok(sk)
    }
}

/// Saves both halves of a keypair, or neither. Never overwrites an existing key file.
pub fn save_keypair(
    secret_key: &HybridSecretKey,
    public_key: &HybridPublicKey,
    secret_path: &Path,
    public_path: &Path,
) -> Result<()> {
    secret_key.save_to_file(secret_path)?;
    if let Err(e) = public_key.save_to_file(public_path) {
        // We created this file just above, so removing it cannot lose an older key.
        let _ = fs::remove_file(secret_path);
        return Err(e);
    }
    Ok(())
}

/// Generates a fresh hybrid Post-Quantum keypair (`X25519` + `ML-KEM-768`, NIST FIPS 203).
pub fn generate_hybrid_keypair() -> (HybridSecretKey, HybridPublicKey) {
    let x_sk = StaticSecret::random_from_rng(OsRng);
    let x_pk = X25519PublicKey::from(&x_sk);

    let (ml_dk, ml_ek) = MlKem768::generate(&mut OsRng);

    let public_key = HybridPublicKey {
        version: FORMAT_VERSION,
        suite: SuiteId::X25519MlKem768Aes256Gcm,
        x25519_pk_b64: BASE64.encode(x_pk.as_bytes()),
        mlkem768_ek_b64: BASE64.encode(ml_ek.as_bytes().as_slice()),
    };

    let x_sk_bytes = Zeroizing::new(x_sk.to_bytes());
    let mut ml_dk_bytes = ml_dk.as_bytes();
    let secret_key = HybridSecretKey {
        version: FORMAT_VERSION,
        suite: SuiteId::X25519MlKem768Aes256Gcm,
        x25519_sk_b64: BASE64.encode(*x_sk_bytes),
        mlkem768_dk_b64: BASE64.encode(ml_dk_bytes.as_slice()),
        public_key: public_key.clone(),
    };

    ml_dk_bytes.as_mut_slice().zeroize();

    (secret_key, public_key)
}

/// Combines the classical X25519 shared secret and the post-quantum ML-KEM-768 shared secret
/// along with the full key-exchange transcript using `HKDF-SHA-256`.
///
/// An attacker must break BOTH X25519 AND ML-KEM-768 to recover the derived AES-256 key.
fn combine_hybrid_secrets(
    ss_x25519: &[u8; 32],
    ss_mlkem: &[u8],
    eph_x25519_pk: &[u8; 32],
    recipient_x25519_pk: &[u8; 32],
    mlkem_ct: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(ss_x25519.len() + ss_mlkem.len()));
    ikm.extend_from_slice(ss_x25519);
    ikm.extend_from_slice(ss_mlkem);

    let ct_hash = Sha256::digest(mlkem_ct);
    let mut info = Vec::with_capacity(HKDF_DOMAIN.len() + 32 + 32 + 32);
    info.extend_from_slice(HKDF_DOMAIN);
    info.extend_from_slice(eph_x25519_pk);
    info.extend_from_slice(recipient_x25519_pk);
    info.extend_from_slice(&ct_hash);

    let hk = Hkdf::<Sha256>::new(None, &ikm);
    let mut okm = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(&info, &mut *okm)
        .map_err(|_| VaultError::KeyDerivation("HKDF-SHA-256 expansion failed".into()))?;
    Ok(okm)
}

/// Encrypts arbitrary bytes to a recipient's hybrid Post-Quantum public key
/// (`X25519 + ML-KEM-768 + HKDF-SHA-256 + AES-256-GCM`).
pub fn encrypt_with_public_key(
    raw_data: &[u8],
    name: &str,
    kind: PayloadKind,
    recipient_pk: &HybridPublicKey,
) -> Result<Vec<u8>> {
    let (recipient_x_bytes, recipient_ml_bytes) = recipient_pk.decode_raw()?;
    let recipient_x_pk = X25519PublicKey::from(recipient_x_bytes);

    let ek_encoded =
        Encoded::<EncapsulationKey<MlKem768Params>>::try_from(recipient_ml_bytes.as_slice())
            .map_err(|_| {
                VaultError::InvalidFormat("invalid ML-KEM-768 encapsulation key length".into())
            })?;
    let ml_ek = EncapsulationKey::<MlKem768Params>::from_bytes(&ek_encoded);

    // 1. Classical X25519 ephemeral Diffie-Hellman
    let eph_x_sk = EphemeralSecret::random_from_rng(OsRng);
    let eph_x_pk = X25519PublicKey::from(&eph_x_sk);
    let ss_x = eph_x_sk.diffie_hellman(&recipient_x_pk);

    // 2. Post-Quantum ML-KEM-768 encapsulation
    let (ml_ct, mut ss_ml) = ml_ek
        .encapsulate(&mut OsRng)
        .map_err(|_| VaultError::Encryption("ML-KEM-768 encapsulation failed".into()))?;

    // 3. Hybrid combiner via HKDF-SHA-256
    let aes_key = combine_hybrid_secrets(
        ss_x.as_bytes(),
        ss_ml.as_slice(),
        eph_x_pk.as_bytes(),
        &recipient_x_bytes,
        ml_ct.as_slice(),
    );
    ss_ml.as_mut_slice().zeroize();
    let aes_key = aes_key?;

    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);

    let header = VaultHeader {
        version: FORMAT_VERSION,
        suite: SuiteId::X25519MlKem768Aes256Gcm,
        payload_kind: kind,
        kdf: None,
        hybrid: Some(HybridHeaderParams {
            recipient_fingerprint: recipient_pk.fingerprint()?,
            eph_x25519_pk_b64: BASE64.encode(eph_x_pk.as_bytes()),
            mlkem768_ct_b64: BASE64.encode(ml_ct.as_slice()),
        }),
        nonce_b64: BASE64.encode(nonce_bytes),
    };

    let aad = encode_header_aad(&header)?;
    let meta = InnerMetadata {
        name: name.to_string(),
    };
    let plaintext = Zeroizing::new(pack_inner_payload(&meta, raw_data)?);

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*aes_key));
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext.as_slice(),
                aad: aad.as_slice(),
            },
        )
        .map_err(|e| VaultError::Encryption(format!("AES-256-GCM encrypt error: {e}")))?;

    let mut envelope = Vec::with_capacity(aad.len() + ciphertext.len());
    envelope.extend_from_slice(&aad);
    envelope.extend_from_slice(&ciphertext);
    Ok(envelope)
}

/// Decrypts a `.pqv` binary envelope encrypted with `X25519 + ML-KEM-768 + AES-256-GCM`.
pub fn decrypt_with_secret_key(
    envelope: &[u8],
    secret_key: &HybridSecretKey,
) -> Result<DecryptedVault> {
    let (header, aad, ciphertext) = parse_envelope(envelope)?;

    if header.suite != SuiteId::X25519MlKem768Aes256Gcm {
        return Err(VaultError::UnsupportedSuite(header.suite.to_string()));
    }

    let hybrid = header
        .hybrid
        .as_ref()
        .ok_or_else(|| VaultError::InvalidFormat("missing hybrid KEM parameters".into()))?;

    let nonce_bytes = BASE64
        .decode(header.nonce_b64.as_bytes())
        .map_err(|e| VaultError::InvalidFormat(format!("invalid nonce base64: {e}")))?;
    if nonce_bytes.len() != NONCE_LEN {
        return Err(VaultError::InvalidFormat(format!(
            "invalid nonce length: expected {NONCE_LEN}, got {}",
            nonce_bytes.len()
        )));
    }

    // Decode header ephemeral X25519 PK & ML-KEM-768 ciphertext
    let eph_x_vec = BASE64
        .decode(hybrid.eph_x25519_pk_b64.as_bytes())
        .map_err(|e| VaultError::InvalidFormat(format!("invalid ephemeral x25519 key: {e}")))?;
    let eph_x_bytes: [u8; 32] = eph_x_vec
        .try_into()
        .map_err(|_| VaultError::InvalidFormat("ephemeral x25519 key must be 32 bytes".into()))?;
    let eph_x_pk = X25519PublicKey::from(eph_x_bytes);

    let ml_ct_vec = BASE64
        .decode(hybrid.mlkem768_ct_b64.as_bytes())
        .map_err(|e| VaultError::InvalidFormat(format!("invalid ml-kem-768 ciphertext: {e}")))?;
    let ml_ct = Ciphertext::<MlKem768>::try_from(ml_ct_vec.as_slice())
        .map_err(|_| VaultError::InvalidFormat("invalid ml-kem-768 ciphertext length".into()))?;

    // Decode recipient secret keys (wrapped in Zeroizing)
    let x_sk_vec = Zeroizing::new(
        BASE64
            .decode(secret_key.x25519_sk_b64.as_bytes())
            .map_err(|e| VaultError::InvalidFormat(format!("invalid x25519 secret key: {e}")))?,
    );
    let mut x_sk_arr = Zeroizing::new([0u8; 32]);
    if x_sk_vec.len() != x_sk_arr.len() {
        return Err(VaultError::InvalidFormat(
            "x25519 secret key must be 32 bytes".into(),
        ));
    }
    x_sk_arr.copy_from_slice(&x_sk_vec);
    let x_sk = StaticSecret::from(*x_sk_arr);

    let ml_dk_vec = Zeroizing::new(
        BASE64
            .decode(secret_key.mlkem768_dk_b64.as_bytes())
            .map_err(|e| {
                VaultError::InvalidFormat(format!("invalid ml-kem-768 secret key: {e}"))
            })?,
    );
    // Borrowed, so no unwiped copy of the key is made.
    let dk_encoded: &Encoded<DecapsulationKey<MlKem768Params>> =
        ml_dk_vec.as_slice().try_into().map_err(|_| {
            VaultError::InvalidFormat("invalid ML-KEM-768 decapsulation key length".into())
        })?;
    let ml_dk = DecapsulationKey::<MlKem768Params>::from_bytes(dk_encoded);

    let (recipient_x_bytes, _) = secret_key.public_key.decode_raw()?;

    // 1. Classical X25519 shared secret
    let ss_x = x_sk.diffie_hellman(&eph_x_pk);

    // 2. Post-Quantum ML-KEM-768 decapsulation (implicit rejection on wrong key)
    let mut ss_ml = ml_dk
        .decapsulate(&ml_ct)
        .map_err(|_| VaultError::AuthenticationFailed)?;

    // 3. Hybrid combiner via HKDF-SHA-256
    let aes_key = combine_hybrid_secrets(
        ss_x.as_bytes(),
        ss_ml.as_slice(),
        &eph_x_bytes,
        &recipient_x_bytes,
        ml_ct.as_slice(),
    );
    ss_ml.as_mut_slice().zeroize();
    let aes_key = aes_key?;

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*aes_key));
    let nonce = Nonce::from_slice(&nonce_bytes);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| VaultError::AuthenticationFailed)?,
    );

    let (metadata, data) = unpack_inner_payload(&plaintext)?;
    Ok(DecryptedVault {
        header,
        metadata,
        data: Zeroizing::new(data),
    })
}
