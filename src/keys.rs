//! Ledger signing keys: Ed25519.
//!
//! A key file is JSON, `{"alg":"Ed25519","seed":"<base64 32 bytes>"}`,
//! written owner-only (0600). It is a ledger key of its own, never a
//! Diverge identity key: see the README on ML-DSA-87.

use std::fs;
use std::io::Write as _;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

pub const ALG: &str = "Ed25519";

#[derive(Serialize, Deserialize)]
struct KeyFile {
    alg: String,
    seed: String,
}

/// A key id: the first 16 hex digits of the SHA-256 of the public key.
pub fn key_id(public: &VerifyingKey) -> String {
    hex::encode(&Sha256::digest(public.as_bytes())[..8])
}

pub fn generate() -> SigningKey {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("OS randomness");
    SigningKey::from_bytes(&seed)
}

pub fn save(key: &SigningKey, path: &Path) -> Result<(), String> {
    let file = KeyFile {
        alg: ALG.into(),
        seed: B64.encode(key.to_bytes()),
    };
    let text = serde_json::to_string_pretty(&file).map_err(|e| e.to_string())? + "\n";
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut f = options
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(text.as_bytes()).map_err(|e| e.to_string())
}

pub fn load(path: &Path) -> Result<SigningKey, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let file: KeyFile =
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    if file.alg != ALG {
        return Err(format!("{}: alg {} is not {ALG}", path.display(), file.alg));
    }
    let seed: [u8; 32] = B64
        .decode(file.seed.trim())
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| format!("{}: the seed is not 32 bytes", path.display()))?;
    Ok(SigningKey::from_bytes(&seed))
}

/// A public key as it is written in a ledger record or given to `verify`:
/// base64 of the 32 bytes.
pub fn public_b64(public: &VerifyingKey) -> String {
    B64.encode(public.as_bytes())
}

pub fn parse_public(text: &str) -> Result<VerifyingKey, String> {
    let text = text.trim();
    // A file holding the base64, or the base64 itself.
    let text = if Path::new(text).is_file() {
        fs::read_to_string(text).map_err(|e| e.to_string())?
    } else {
        text.to_string()
    };
    let bytes: [u8; 32] = B64
        .decode(text.trim())
        .map_err(|e| format!("public key: {e}"))?
        .try_into()
        .map_err(|_| "public key: not 32 bytes".to_string())?;
    VerifyingKey::from_bytes(&bytes).map_err(|e| format!("public key: {e}"))
}

pub fn sign(key: &SigningKey, message: &[u8]) -> String {
    B64.encode(key.sign(message).to_bytes())
}

pub fn verify(public: &VerifyingKey, message: &[u8], signature_b64: &str) -> bool {
    let Ok(bytes) = B64.decode(signature_b64) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(&bytes) else {
        return false;
    };
    public.verify_strict(message, &signature).is_ok()
}
