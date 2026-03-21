//! License caching and validation
//!
//! Handles storing and retrieving payment licenses from disk.
//! Licenses are hardware-bound to prevent copying.

use crate::{
    crypto::{decrypt_from_cache, derive_cache_key, encrypt_for_cache, KEY_SIZE},
    fingerprint::generate_fingerprint,
    metadata::ProtectionMetadata,
    StubError, StubResult,
};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::path::PathBuf;

/// License cache directory name
const LICENSE_DIR: &str = ".x402-licenses";

/// License file name
const LICENSE_FILE: &str = "license.json";

/// Cached license data
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CachedLicense {
    /// File hash this license is for
    pub file_hash: String,

    /// Transaction hash from settlement
    pub transaction_hash: String,

    /// Encrypted decryption key (hex)
    pub encrypted_key: String,

    /// Timestamp when acquired
    pub acquired_at: String,

    /// Hardware fingerprint at acquisition time
    pub hardware_fingerprint: String,

    /// Optional expiration timestamp
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,

    /// Remaining runs for pay-per-run model
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_runs: Option<u64>,
}

/// Lock file name
const LOCK_FILE: &str = "cache.lock";

/// Get the cache directory for a file
fn get_cache_dir(file_hash: &str) -> StubResult<PathBuf> {
    let home = dirs::home_dir()
        .ok_or_else(|| StubError::LicenseError("Could not determine home directory".into()))?;

    Ok(home.join(LICENSE_DIR).join(file_hash))
}

/// Acquire an exclusive file lock for license cache operations.
/// Returns a File handle — the lock is held as long as the File is open.
fn acquire_lock(file_hash: &str) -> StubResult<File> {
    let cache_dir = get_cache_dir(file_hash)?;
    std::fs::create_dir_all(&cache_dir)
        .map_err(|e| StubError::LicenseError(format!("Failed to create cache dir: {}", e)))?;

    let lock_path = cache_dir.join(LOCK_FILE);
    let lock_file = File::create(&lock_path)
        .map_err(|e| StubError::LicenseError(format!("Failed to create lock file: {}", e)))?;

    lock_file
        .lock_exclusive()
        .map_err(|e| StubError::LicenseError(format!("Failed to acquire lock: {}", e)))?;

    Ok(lock_file)
}

/// Check for a valid cached license
///
/// Returns the decryption key if a valid license exists.
/// Uses file locking to prevent race conditions with concurrent executions.
pub fn check_license(metadata: &ProtectionMetadata) -> StubResult<Option<Vec<u8>>> {
    let _lock = acquire_lock(&metadata.original_hash)?;
    let cache_dir = get_cache_dir(&metadata.original_hash)?;
    let license_path = cache_dir.join(LICENSE_FILE);

    // Check if license file exists
    if !license_path.exists() {
        return Ok(None);
    }

    // Read license file
    let license_json = std::fs::read_to_string(&license_path)
        .map_err(|e| StubError::LicenseError(format!("Failed to read license: {}", e)))?;

    let mut license: CachedLicense = serde_json::from_str(&license_json)
        .map_err(|e| StubError::LicenseError(format!("Invalid license format: {}", e)))?;

    // Verify file hash matches
    if license.file_hash != metadata.original_hash {
        return Ok(None);
    }

    // Check expiration
    if let Some(valid_until) = &license.valid_until {
        // Parse ISO 8601 timestamp and compare with now
        // For simplicity, we'll do string comparison (works for ISO 8601)
        let now = chrono_lite_now();
        if now.as_str() > valid_until.as_str() {
            // License expired - remove it
            let _ = std::fs::remove_file(&license_path);
            return Ok(None);
        }
    }

    // Check remaining runs for pay-per-run model
    if let Some(remaining) = license.remaining_runs {
        if remaining == 0 {
            // No runs left - remove the license
            let _ = std::fs::remove_file(&license_path);
            return Ok(None);
        }
    }

    // Verify hardware fingerprint
    let current_fingerprint = generate_fingerprint()?;
    if license.hardware_fingerprint != current_fingerprint {
        return Err(StubError::HardwareMismatch(
            "License was acquired on a different machine".into(),
        ));
    }

    // Decrypt the decryption key
    let encrypted_key = hex::decode(&license.encrypted_key)
        .map_err(|e| StubError::LicenseError(format!("Invalid encrypted key: {}", e)))?;

    let cache_key = derive_cache_key(&current_fingerprint, &metadata.original_hash)?;
    let decryption_key = decrypt_from_cache(&encrypted_key, &cache_key)?;

    if decryption_key.len() != KEY_SIZE {
        return Err(StubError::LicenseError(
            "Invalid decryption key size".into(),
        ));
    }

    // Decrement remaining runs for pay-per-run licenses (under the existing lock)
    if let Some(remaining) = license.remaining_runs {
        if remaining > 0 {
            license.remaining_runs = Some(remaining - 1);
            let updated_json = serde_json::to_string_pretty(&license).map_err(|e| {
                StubError::LicenseError(format!("Failed to serialize license: {}", e))
            })?;
            std::fs::write(&license_path, updated_json)
                .map_err(|e| StubError::LicenseError(format!("Failed to update license: {}", e)))?;
        }
    }

    Ok(Some(decryption_key))
}

/// Cache a license after successful payment.
/// Uses file locking to prevent race conditions with concurrent executions.
pub fn cache_license(metadata: &ProtectionMetadata, decryption_key: &[u8]) -> StubResult<()> {
    let _lock = acquire_lock(&metadata.original_hash)?;
    let cache_dir = get_cache_dir(&metadata.original_hash)?;

    // Create cache directory
    std::fs::create_dir_all(&cache_dir)
        .map_err(|e| StubError::LicenseError(format!("Failed to create cache dir: {}", e)))?;

    // Generate hardware fingerprint
    let fingerprint = generate_fingerprint()?;

    // Encrypt decryption key with cache key
    let cache_key = derive_cache_key(&fingerprint, &metadata.original_hash)?;
    let encrypted_key = encrypt_for_cache(decryption_key, &cache_key)?;

    // Compute validity based on licensing model
    let valid_until = if metadata.licensing.model == "subscription" {
        metadata
            .licensing
            .valid_days
            .map(|days| chrono_lite_add_days(days))
    } else {
        None
    };

    let remaining_runs = if metadata.licensing.model == "pay-per-run" {
        metadata.licensing.max_runs
    } else {
        None
    };

    // Build license object
    let license = CachedLicense {
        file_hash: metadata.original_hash.clone(),
        transaction_hash: String::new(), // Will be set by caller
        encrypted_key: hex::encode(encrypted_key),
        acquired_at: chrono_lite_now().to_string(),
        hardware_fingerprint: fingerprint,
        valid_until,
        remaining_runs,
    };

    // Write license file
    let license_json = serde_json::to_string_pretty(&license)
        .map_err(|e| StubError::LicenseError(format!("Failed to serialize license: {}", e)))?;

    let license_path = cache_dir.join(LICENSE_FILE);
    std::fs::write(&license_path, license_json)
        .map_err(|e| StubError::LicenseError(format!("Failed to write license: {}", e)))?;

    Ok(())
}

/// Cache a license with transaction hash.
/// Uses file locking to prevent race conditions with concurrent executions.
pub fn cache_license_with_tx(
    metadata: &ProtectionMetadata,
    decryption_key: &[u8],
    transaction_hash: &str,
) -> StubResult<()> {
    let _lock = acquire_lock(&metadata.original_hash)?;
    let cache_dir = get_cache_dir(&metadata.original_hash)?;

    // Create cache directory
    std::fs::create_dir_all(&cache_dir)
        .map_err(|e| StubError::LicenseError(format!("Failed to create cache dir: {}", e)))?;

    // Generate hardware fingerprint
    let fingerprint = generate_fingerprint()?;

    // Encrypt decryption key with cache key
    let cache_key = derive_cache_key(&fingerprint, &metadata.original_hash)?;
    let encrypted_key = encrypt_for_cache(decryption_key, &cache_key)?;

    // Compute validity based on licensing model
    let valid_until = if metadata.licensing.model == "subscription" {
        metadata
            .licensing
            .valid_days
            .map(|days| chrono_lite_add_days(days))
    } else {
        None
    };

    let remaining_runs = if metadata.licensing.model == "pay-per-run" {
        metadata.licensing.max_runs
    } else {
        None
    };

    // Build license object
    let license = CachedLicense {
        file_hash: metadata.original_hash.clone(),
        transaction_hash: transaction_hash.to_string(),
        encrypted_key: hex::encode(encrypted_key),
        acquired_at: chrono_lite_now().to_string(),
        hardware_fingerprint: fingerprint,
        valid_until,
        remaining_runs,
    };

    // Write license file
    let license_json = serde_json::to_string_pretty(&license)
        .map_err(|e| StubError::LicenseError(format!("Failed to serialize license: {}", e)))?;

    let license_path = cache_dir.join(LICENSE_FILE);
    std::fs::write(&license_path, license_json)
        .map_err(|e| StubError::LicenseError(format!("Failed to write license: {}", e)))?;

    Ok(())
}

/// Remove cached license
pub fn remove_license(file_hash: &str) -> StubResult<()> {
    let cache_dir = get_cache_dir(file_hash)?;

    if cache_dir.exists() {
        std::fs::remove_dir_all(&cache_dir)
            .map_err(|e| StubError::LicenseError(format!("Failed to remove license: {}", e)))?;
    }

    Ok(())
}

/// Simple ISO 8601 timestamp (without external dependencies)
fn chrono_lite_now() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};

    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();

    let secs = duration.as_secs();

    // Convert to components (simplified - doesn't handle leap seconds)
    let days_since_epoch = secs / 86400;
    let time_of_day = secs % 86400;

    let hours = time_of_day / 3600;
    let minutes = (time_of_day % 3600) / 60;
    let seconds = time_of_day % 60;

    // Calculate year/month/day (simplified algorithm)
    let mut days = days_since_epoch as i64;
    let mut year = 1970i32;

    loop {
        let days_in_year = if is_leap_year(year) { 366 } else { 365 };
        if days < days_in_year {
            break;
        }
        days -= days_in_year;
        year += 1;
    }

    let mut month = 1u32;
    let days_in_months = if is_leap_year(year) {
        [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    } else {
        [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    };

    for &dim in &days_in_months {
        if days < dim as i64 {
            break;
        }
        days -= dim as i64;
        month += 1;
    }

    let day = days + 1;

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, month, day, hours, minutes, seconds
    )
}

/// Compute an ISO 8601 timestamp `days` in the future from now
fn chrono_lite_add_days(days: u64) -> String {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    let future = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        + Duration::from_secs(days * 86400);

    let secs = future.as_secs();

    let days_since_epoch = secs / 86400;
    let time_of_day = secs % 86400;

    let hours = time_of_day / 3600;
    let minutes = (time_of_day % 3600) / 60;
    let seconds = time_of_day % 60;

    let mut d = days_since_epoch as i64;
    let mut year = 1970i32;

    loop {
        let days_in_year = if is_leap_year(year) { 366 } else { 365 };
        if d < days_in_year {
            break;
        }
        d -= days_in_year;
        year += 1;
    }

    let mut month = 1u32;
    let days_in_months = if is_leap_year(year) {
        [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    } else {
        [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    };

    for &dim in &days_in_months {
        if d < dim as i64 {
            break;
        }
        d -= dim as i64;
        month += 1;
    }

    let day = d + 1;

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, month, day, hours, minutes, seconds
    )
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

/// Get home directory (cross-platform)
mod dirs {
    use std::path::PathBuf;

    pub fn home_dir() -> Option<PathBuf> {
        #[cfg(windows)]
        {
            std::env::var("USERPROFILE").ok().map(PathBuf::from)
        }

        #[cfg(unix)]
        {
            std::env::var("HOME").ok().map(PathBuf::from)
        }
    }
}
