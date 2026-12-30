//! Checks that secrets are wiped before their heap memory is freed.
//!
//! A custom allocator scans every freed block for known secrets. This covers the heap only:
//! stack copies and CPU registers cannot be observed this way.

use std::alloc::{GlobalAlloc, Layout, System};
use std::fs;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use pq_crypto::{
    HybridSecretKey, KdfProfile, PayloadKind, decrypt_secret_text, decrypt_secret_text_hybrid,
    decrypt_with_password, encrypt_path_to_file, encrypt_secret_text_armor,
    encrypt_secret_text_hybrid_armor, encrypt_with_password, generate_hybrid_keypair,
};
use zeroize::ZeroizeOnDrop;

const PLAINTEXT: &str = "MARKER-plaintext-abandon-ability-able";
const FAST: KdfProfile = KdfProfile::Custom {
    m_cost_kib: 64,
    t_cost: 1,
    p_cost: 1,
};

static ARMED: AtomicBool = AtomicBool::new(false);
static LEAKS: AtomicUsize = AtomicUsize::new(0);
static SECRETS: OnceLock<Vec<Vec<u8>>> = OnceLock::new();

struct ScanningAllocator;

// SAFETY: defers to `System`. `realloc` keeps its default (alloc, copy, dealloc), so buffers
// that grow are scanned too.
unsafe impl GlobalAlloc for ScanningAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // Zeroed so that scanning unused capacity never reads uninitialized memory.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ARMED.load(Ordering::SeqCst)
            && let Some(secrets) = SECRETS.get()
        {
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            for secret in secrets {
                if block.windows(secret.len()).any(|w| w == secret) {
                    LEAKS.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: ScanningAllocator = ScanningAllocator;

/// Runs `f` and returns how many freed blocks still contained a secret.
fn leaks(f: impl FnOnce()) -> usize {
    LEAKS.store(0, Ordering::SeqCst);
    ARMED.store(true, Ordering::SeqCst);
    f();
    ARMED.store(false, Ordering::SeqCst);
    LEAKS.load(Ordering::SeqCst)
}

// One test function: the allocator state is shared by the whole process.
#[test]
fn test_secrets_are_wiped_before_memory_is_freed() {
    let dir = tempfile::tempdir().unwrap();
    let (sk, pk) = generate_hybrid_keypair();
    SECRETS
        .set(vec![
            PLAINTEXT.as_bytes().to_vec(),
            sk.x25519_sk_b64.as_bytes().to_vec(),
            sk.mlkem768_dk_b64.as_bytes()[..64].to_vec(),
            BASE64.decode(&sk.x25519_sk_b64).unwrap(),
            BASE64.decode(&sk.mlkem768_dk_b64).unwrap()[..48].to_vec(),
        ])
        .unwrap();

    // The detector itself must work, or the checks below prove nothing.
    assert_eq!(leaks(|| drop(PLAINTEXT.to_string())), 1);

    let password_mode = leaks(|| {
        let armor = encrypt_secret_text_armor(PLAINTEXT, b"password", FAST).unwrap();
        let text = decrypt_secret_text(armor.as_bytes(), b"password").unwrap();
        assert_eq!(*text, PLAINTEXT);
    });
    assert_eq!(password_mode, 0, "password encrypt/decrypt");

    let source = dir.path().join("note.txt");
    fs::write(&source, PLAINTEXT).unwrap();
    let file_mode = leaks(|| {
        let out = dir.path().join("note.pqv");
        encrypt_path_to_file(&source, &out, b"password", FAST).unwrap();
        decrypt_with_password(&fs::read(&out).unwrap(), b"password").unwrap();
    });
    assert_eq!(file_mode, 0, "file encrypt/decrypt");

    let mut not_utf8 = PLAINTEXT.as_bytes().to_vec();
    not_utf8.push(0xFF);
    let vault =
        encrypt_with_password(&not_utf8, "", PayloadKind::SecretText, b"password", FAST).unwrap();
    let invalid_text = leaks(|| assert!(decrypt_secret_text(&vault, b"password").is_err()));
    assert_eq!(invalid_text, 0, "non-UTF-8 secret");

    let key_path = dir.path().join("k.pqkey");
    let hybrid_mode = leaks(|| {
        sk.save_to_file(&key_path).unwrap();
        let loaded = HybridSecretKey::load_from_file(&key_path).unwrap();
        let armor = encrypt_secret_text_hybrid_armor(PLAINTEXT, &pk).unwrap();
        let text = decrypt_secret_text_hybrid(armor.as_bytes(), &loaded).unwrap();
        assert_eq!(*text, PLAINTEXT);
        drop(loaded);
        drop(sk);
    });
    assert_eq!(hybrid_mode, 0, "hybrid keys and encrypt/decrypt");
}

/// Fails to compile if a dependency's `zeroize` feature gets turned off.
#[test]
fn test_key_types_are_wiped_on_drop() {
    fn wiped<T: ZeroizeOnDrop>() {}
    wiped::<HybridSecretKey>();
    wiped::<aes::Aes256>();
    wiped::<ml_kem::kem::DecapsulationKey<ml_kem::MlKem768Params>>();
}
