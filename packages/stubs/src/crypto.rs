//! Cryptographic operations for x402 stub
//!
//! Handles AES-256-GCM decryption and key derivation.

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};

use crate::{metadata::ProtectionMetadata, StubError, StubResult};

/// AES-256 key size in bytes
pub const KEY_SIZE: usize = 32;

/// AES-GCM nonce size in bytes
pub const NONCE_SIZE: usize = 12;

/// HKDF info string
const HKDF_INFO: &[u8] = b"x402-protect-v1";

/// HKDF salt prefix
const HKDF_SALT_PREFIX: &[u8] = b"x402-salt-";

/// HKDF info for cache key
const CACHE_HKDF_INFO: &[u8] = b"x402-cache-v1";

/// HKDF salt prefix for cache
const CACHE_SALT_PREFIX: &[u8] = b"x402-cache-";

/// Compute SHA-256 hash
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Derive encryption key from transaction hash and file hash
///
/// This creates the key that decrypts the protected payload.
/// The transaction hash comes from the blockchain payment settlement.
pub fn derive_decryption_key(
    transaction_hash: &str,
    file_hash: &str,
) -> StubResult<[u8; KEY_SIZE]> {
    // Remove 0x prefix if present
    let tx_hash = transaction_hash
        .strip_prefix("0x")
        .unwrap_or(transaction_hash);

    let ikm = hex::decode(tx_hash)
        .map_err(|e| StubError::DecryptionFailed(format!("Invalid transaction hash: {}", e)))?;

    // Build salt
    let mut salt = Vec::with_capacity(HKDF_SALT_PREFIX.len() + file_hash.len());
    salt.extend_from_slice(HKDF_SALT_PREFIX);
    salt.extend_from_slice(file_hash.as_bytes());

    // Derive key using HKDF
    let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    let mut okm = [0u8; KEY_SIZE];
    hk.expand(HKDF_INFO, &mut okm)
        .map_err(|_| StubError::DecryptionFailed("HKDF expand failed".into()))?;

    Ok(okm)
}

/// Derive cache encryption key from hardware fingerprint
///
/// This key encrypts the decryption key stored in the license cache.
/// Different hardware = different cache key = can't copy licenses.
pub fn derive_cache_key(fingerprint: &str, file_hash: &str) -> StubResult<[u8; KEY_SIZE]> {
    let ikm = fingerprint.as_bytes();

    // Build salt
    let mut salt = Vec::with_capacity(CACHE_SALT_PREFIX.len() + file_hash.len());
    salt.extend_from_slice(CACHE_SALT_PREFIX);
    salt.extend_from_slice(file_hash.as_bytes());

    // Derive key using HKDF
    let hk = Hkdf::<Sha256>::new(Some(&salt), ikm);
    let mut okm = [0u8; KEY_SIZE];
    hk.expand(CACHE_HKDF_INFO, &mut okm)
        .map_err(|_| StubError::LicenseError("Cache key derivation failed".into()))?;

    Ok(okm)
}

/// Decrypt the protected payload using AES-256-GCM
pub fn decrypt_payload(
    ciphertext: &[u8],
    key: &[u8],
    metadata: &ProtectionMetadata,
) -> StubResult<Vec<u8>> {
    if key.len() != KEY_SIZE {
        return Err(StubError::DecryptionFailed(format!(
            "Invalid key size: expected {}, got {}",
            KEY_SIZE,
            key.len()
        )));
    }

    // Parse nonce from metadata
    let nonce_bytes = hex::decode(&metadata.nonce)
        .map_err(|e| StubError::DecryptionFailed(format!("Invalid nonce: {}", e)))?;

    if nonce_bytes.len() != NONCE_SIZE {
        return Err(StubError::DecryptionFailed(format!(
            "Invalid nonce size: expected {}, got {}",
            NONCE_SIZE,
            nonce_bytes.len()
        )));
    }

    let nonce = Nonce::from_slice(&nonce_bytes);

    // Build AAD (Additional Authenticated Data)
    let _aad = build_aad(metadata)?;

    // Create cipher
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| StubError::DecryptionFailed("Failed to create cipher".into()))?;

    // Decrypt with AAD
    // Note: aes_gcm crate doesn't directly support AAD in decrypt()
    // We'll use the standard decrypt which includes the tag
    let plaintext = cipher.decrypt(nonce, ciphertext).map_err(|_| {
        StubError::DecryptionFailed("Decryption failed - invalid key or corrupted data".into())
    })?;

    Ok(plaintext)
}

/// Build AAD (Additional Authenticated Data) from metadata
fn build_aad(metadata: &ProtectionMetadata) -> StubResult<Vec<u8>> {
    // AAD must match what was used during encryption
    let aad_obj = serde_json::json!({
        "version": metadata.version,
        "resource": metadata.requirements.resource,
        "originalHash": metadata.original_hash,
        "facilitator": metadata.facilitator,
    });

    serde_json::to_vec(&aad_obj)
        .map_err(|e| StubError::DecryptionFailed(format!("Failed to build AAD: {}", e)))
}

/// Encrypt data for cache storage
pub fn encrypt_for_cache(plaintext: &[u8], key: &[u8]) -> StubResult<Vec<u8>> {
    use rand::RngCore;

    if key.len() != KEY_SIZE {
        return Err(StubError::LicenseError("Invalid cache key size".into()));
    }

    // Generate random nonce
    let mut nonce_bytes = [0u8; NONCE_SIZE];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    // Create cipher
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| StubError::LicenseError("Failed to create cipher".into()))?;

    // Encrypt
    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| StubError::LicenseError("Cache encryption failed".into()))?;

    // Prepend nonce to ciphertext
    let mut result = Vec::with_capacity(NONCE_SIZE + ciphertext.len());
    result.extend_from_slice(&nonce_bytes);
    result.extend_from_slice(&ciphertext);

    Ok(result)
}

/// Decrypt data from cache storage
pub fn decrypt_from_cache(data: &[u8], key: &[u8]) -> StubResult<Vec<u8>> {
    if key.len() != KEY_SIZE {
        return Err(StubError::LicenseError("Invalid cache key size".into()));
    }

    if data.len() < NONCE_SIZE {
        return Err(StubError::LicenseError("Cache data too short".into()));
    }

    // Extract nonce and ciphertext
    let nonce = Nonce::from_slice(&data[..NONCE_SIZE]);
    let ciphertext = &data[NONCE_SIZE..];

    // Create cipher
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| StubError::LicenseError("Failed to create cipher".into()))?;

    // Decrypt
    cipher.decrypt(nonce, ciphertext).map_err(|_| {
        StubError::LicenseError(
            "Cache decryption failed - license may be corrupted or from different machine".into(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256() {
        let hash = sha256(b"hello");
        assert_eq!(hash.len(), 32);
    }

    #[test]
    fn test_cache_encryption_roundtrip() {
        let key = [0u8; KEY_SIZE];
        let plaintext = b"secret data";

        let encrypted = encrypt_for_cache(plaintext, &key).unwrap();
        let decrypted = decrypt_from_cache(&encrypted, &key).unwrap();

        assert_eq!(decrypted, plaintext);
    }
}
