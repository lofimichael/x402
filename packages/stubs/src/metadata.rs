//! Protection metadata parsing
//!
//! Reads and parses x402 protection metadata embedded in executables.

use crate::{StubError, StubResult, X402_MAGIC};
use serde::{Deserialize, Serialize};

/// Payment requirements embedded in protected file
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaymentRequirements {
    /// Payment scheme (currently only "exact")
    pub scheme: String,

    /// Blockchain network
    pub network: String,

    /// Amount in smallest units
    pub max_amount_required: String,

    /// Token contract address
    pub asset: String,

    /// Recipient wallet address
    pub pay_to: String,

    /// Resource identifier
    pub resource: String,

    /// Human-readable description
    pub description: String,

    /// Maximum timeout in seconds
    pub max_timeout_seconds: u32,
}

/// Protection metadata embedded in the executable
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectionMetadata {
    /// Metadata version
    pub version: u32,

    /// Payment requirements
    pub requirements: PaymentRequirements,

    /// Facilitator URL
    pub facilitator: String,

    /// SHA-256 hash of original file
    pub original_hash: String,

    /// Original entry point offset
    pub original_entry_point: usize,

    /// Offset of encrypted payload in file
    pub encrypted_payload_offset: usize,

    /// Size of encrypted payload
    pub encrypted_payload_size: usize,

    /// AES-GCM nonce (hex)
    pub nonce: String,

    /// Executable format (pe, elf, macho)
    pub format: String,

    /// Creation timestamp
    pub created_at: String,

    /// Hardware fingerprint requirement
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hardware_fingerprint: Option<String>,
}

/// Find and parse x402 metadata from executable data
pub fn find_metadata(data: &[u8]) -> StubResult<ProtectionMetadata> {
    // Search for x402 magic marker (search from end backwards)
    let magic_pos = find_magic(data).ok_or_else(|| {
        StubError::InvalidMetadata("x402 magic marker not found".into())
    })?;

    // Read metadata length (4 bytes after magic, little-endian)
    let length_pos = magic_pos + X402_MAGIC.len();
    if length_pos + 4 > data.len() {
        return Err(StubError::InvalidMetadata(
            "Metadata length extends beyond file".into(),
        ));
    }

    let metadata_length = u32::from_le_bytes([
        data[length_pos],
        data[length_pos + 1],
        data[length_pos + 2],
        data[length_pos + 3],
    ]) as usize;

    // Read metadata JSON
    let metadata_start = length_pos + 4;
    let metadata_end = metadata_start + metadata_length;

    if metadata_end > data.len() {
        return Err(StubError::InvalidMetadata(
            "Metadata extends beyond file".into(),
        ));
    }

    let metadata_bytes = &data[metadata_start..metadata_end];
    let metadata_str = std::str::from_utf8(metadata_bytes)
        .map_err(|e| StubError::InvalidMetadata(format!("Invalid UTF-8: {}", e)))?;

    let metadata: ProtectionMetadata = serde_json::from_str(metadata_str)?;

    Ok(metadata)
}

/// Find x402 magic marker in data (search from end)
fn find_magic(data: &[u8]) -> Option<usize> {
    if data.len() < X402_MAGIC.len() {
        return None;
    }

    // Search backwards from end
    for i in (0..=data.len() - X402_MAGIC.len()).rev() {
        if data[i..i + X402_MAGIC.len()] == X402_MAGIC {
            return Some(i);
        }
    }

    None
}

impl ProtectionMetadata {
    /// Check if hardware binding is required
    pub fn requires_hardware_binding(&self) -> bool {
        self.hardware_fingerprint.as_deref() == Some("REQUIRED")
    }

    /// Get price as human-readable string
    pub fn price_display(&self) -> String {
        let amount: u64 = self.requirements.max_amount_required.parse().unwrap_or(0);
        let dollars = amount / 1_000_000;
        let cents = (amount % 1_000_000) / 10_000;
        format!("${}.{:02}", dollars, cents)
    }

    /// Get network display name
    pub fn network_display(&self) -> &str {
        match self.requirements.network.as_str() {
            "base" => "Base Mainnet",
            "base-sepolia" => "Base Sepolia (Testnet)",
            "ethereum" => "Ethereum Mainnet",
            "ethereum-sepolia" => "Ethereum Sepolia (Testnet)",
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_find_magic() {
        let mut data = vec![0u8; 100];
        // Insert magic at position 50
        data[50..54].copy_from_slice(&X402_MAGIC);

        assert_eq!(find_magic(&data), Some(50));
    }

    #[test]
    fn test_price_display() {
        let metadata = ProtectionMetadata {
            version: 1,
            requirements: PaymentRequirements {
                scheme: "exact".into(),
                network: "base".into(),
                max_amount_required: "9990000".into(), // $9.99
                asset: "0x...".into(),
                pay_to: "0x...".into(),
                resource: "test".into(),
                description: "Test".into(),
                max_timeout_seconds: 600,
            },
            facilitator: "https://x402.org/facilitator".into(),
            original_hash: "abc123".into(),
            original_entry_point: 0,
            encrypted_payload_offset: 0,
            encrypted_payload_size: 0,
            nonce: "000000000000".into(),
            format: "pe".into(),
            created_at: "2024-01-01T00:00:00Z".into(),
            hardware_fingerprint: None,
        };

        assert_eq!(metadata.price_display(), "$9.99");
    }
}
