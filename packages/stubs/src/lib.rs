//! x402 Loader Stub
//!
//! This library provides the core functionality for x402-signed executables.
//! It handles:
//! - Reading embedded protection metadata
//! - Checking and caching licenses
//! - Verifying payments with the facilitator
//! - Decrypting and executing the protected payload
//!
//! The stub is designed to be small (~100KB) and have no runtime dependencies.

pub mod crypto;
pub mod error;
pub mod fingerprint;
pub mod license;
pub mod loader;
pub mod metadata;
pub mod payment;
pub mod x402;

pub use error::StubError;
use metadata::ProtectionMetadata;

/// Magic bytes to identify x402-signed files
pub const X402_MAGIC: [u8; 4] = [0x78, 0x34, 0x30, 0x32]; // "x402"

/// Result type for stub operations
pub type StubResult<T> = Result<T, StubError>;

/// Main entry point for the stub
///
/// This function:
/// 1. Reads protection metadata from the current executable
/// 2. Checks for a valid cached license
/// 3. If no license: initiates payment flow
/// 4. Decrypts the payload
/// 5. Executes the original program
pub fn run() -> StubResult<()> {
    // Get path to current executable
    let exe_path = std::env::current_exe().map_err(|e| StubError::Io(e.to_string()))?;

    // Read the executable
    let exe_data = std::fs::read(&exe_path).map_err(|e| StubError::Io(e.to_string()))?;

    // Find and parse metadata
    let metadata = metadata::find_metadata(&exe_data)?;

    // TODO: Verify Ed25519 signature on metadata once ed25519-dalek is integrated.
    // This should call a verify_signature(&metadata) function that:
    // 1. Strips the signature field from metadata
    // 2. JCS-canonicalizes (RFC 8785) the remaining fields
    // 3. Verifies the Ed25519 signature using the embedded public key
    // 4. Returns StubError::InvalidSignature if verification fails
    // See packages/core/src/signing.ts verifyMetadataSignature() for reference impl.

    // Check license cache
    match license::check_license(&metadata)? {
        Some(key) => {
            // Valid license found - decrypt and execute
            execute_payload(&exe_data, &metadata, &key)
        }
        None => {
            // No valid license - initiate payment
            let key = payment::acquire_payment(&metadata)?;

            // Cache the license
            license::cache_license(&metadata, &key)?;

            // Decrypt and execute
            execute_payload(&exe_data, &metadata, &key)
        }
    }
}

/// Decrypt and execute the protected payload
fn execute_payload(exe_data: &[u8], metadata: &ProtectionMetadata, key: &[u8]) -> StubResult<()> {
    // Extract encrypted payload
    let payload_start = metadata.encrypted_payload_offset;
    let payload_end = payload_start + metadata.encrypted_payload_size;

    if payload_end > exe_data.len() {
        return Err(StubError::InvalidMetadata(
            "Payload extends beyond file".into(),
        ));
    }

    let encrypted_payload = &exe_data[payload_start..payload_end];

    // Decrypt payload
    let decrypted = crypto::decrypt_payload(encrypted_payload, key, metadata)?;

    // Verify hash matches original
    let hash = crypto::sha256(&decrypted);
    let hash_hex = hex::encode(hash);

    if hash_hex != metadata.original_hash {
        return Err(StubError::DecryptionFailed(
            "Hash mismatch after decryption".into(),
        ));
    }

    // Execute in memory
    loader::execute_in_memory(&decrypted, metadata)
}

/// Version of the stub
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
