//! Protection metadata parsing (v2)
//!
//! Reads and parses x402 protection metadata embedded in executables.
//! Schema source of truth: schemas/metadata-v2.schema.json

use crate::{StubError, StubResult, X402_MAGIC};
use serde::{Deserialize, Serialize};

/// x402 on-chain payment option
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaymentX402 {
    /// Payment protocol identifier
    pub protocol: String, // "x402"

    /// Blockchain network
    pub network: String,

    /// Payment destination address
    pub pay_to: String,

    /// Amount in smallest unit of the asset (string to avoid float issues)
    pub amount: String,

    /// Token contract address (optional — omit for native currency)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset: Option<String>,

    /// Facilitator URL
    #[serde(skip_serializing_if = "Option::is_none")]
    pub facilitator: Option<String>,
}

/// Stripe Machine Payments Protocol (MPP) payment option
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaymentMpp {
    /// Payment protocol identifier
    pub protocol: String, // "mpp"

    /// Stripe MPP profile identifier
    pub stripe_profile: String,

    /// Amount in smallest currency unit
    pub amount: u64,

    /// ISO 4217 currency code, lowercase
    pub currency: String,
}

/// A payment entry (untagged — protocol field determines variant)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PaymentEntry {
    X402(PaymentX402),
    Mpp(PaymentMpp),
}

/// Ed25519 developer signature
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignatureMetadata {
    /// Signing algorithm — "ed25519"
    pub algorithm: String,

    /// Hex-encoded Ed25519 public key (32 bytes = 64 hex chars)
    pub public_key: String,

    /// Hex-encoded Ed25519 signature (64 bytes = 128 hex chars)
    pub signature: String,

    /// ISO 8601 timestamp of when the signature was created
    pub signed_at: String,
}

/// Licensing terms
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LicensingTerms {
    /// Licensing model: "perpetual", "pay-per-run", or "subscription"
    pub model: String,

    /// Max runs for pay-per-run model
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_runs: Option<u64>,

    /// Valid days for subscription model
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_days: Option<u64>,
}

/// Protection metadata v2 embedded in the executable
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectionMetadata {
    /// Metadata version — must be 2
    pub version: u32,

    /// Magic identifier — "x402"
    pub magic: String,

    /// Resource identifier (filename or slug)
    pub resource: String,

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

    /// Ed25519 developer signature (optional until signing is implemented)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<SignatureMetadata>,

    /// Payment options
    pub payments: Vec<PaymentEntry>,

    /// Licensing terms
    pub licensing: LicensingTerms,
}

/// Find and parse x402 metadata from executable data
pub fn find_metadata(data: &[u8]) -> StubResult<ProtectionMetadata> {
    // Search for x402 magic marker (search from end backwards)
    let magic_pos = find_magic(data)
        .ok_or_else(|| StubError::InvalidMetadata("x402 magic marker not found".into()))?;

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

    /// Get the first x402 payment entry (if any)
    pub fn first_x402_payment(&self) -> Option<&PaymentX402> {
        self.payments.iter().find_map(|p| match p {
            PaymentEntry::X402(x) => Some(x),
            _ => None,
        })
    }

    /// Get facilitator URL from the first x402 payment entry
    pub fn facilitator_url(&self) -> Option<&str> {
        self.first_x402_payment()
            .and_then(|p| p.facilitator.as_deref())
    }

    /// Get price as human-readable string
    pub fn price_display(&self) -> String {
        let amount_str = self
            .first_x402_payment()
            .map(|p| p.amount.as_str())
            .unwrap_or("0");
        let amount: u64 = amount_str.parse().unwrap_or(0);
        let dollars = amount / 1_000_000;
        let cents = (amount % 1_000_000) / 10_000;
        format!("${}.{:02}", dollars, cents)
    }

    /// Get network display name
    pub fn network_display(&self) -> &str {
        let network = self
            .first_x402_payment()
            .map(|p| p.network.as_str())
            .unwrap_or("unknown");
        match network {
            "base" => "Base Mainnet",
            "base-sepolia" => "Base Sepolia (Testnet)",
            "ethereum" => "Ethereum Mainnet",
            "ethereum-sepolia" => "Ethereum Sepolia (Testnet)",
            "solana" => "Solana Mainnet",
            "solana-devnet" => "Solana Devnet",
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
            version: 2,
            magic: "x402".into(),
            resource: "test".into(),
            original_hash: "abc123".into(),
            original_entry_point: 0,
            encrypted_payload_offset: 0,
            encrypted_payload_size: 0,
            nonce: "000000000000".into(),
            format: "pe".into(),
            created_at: "2024-01-01T00:00:00Z".into(),
            hardware_fingerprint: None,
            signature: None,
            payments: vec![PaymentEntry::X402(PaymentX402 {
                protocol: "x402".into(),
                network: "base".into(),
                pay_to: "0x...".into(),
                amount: "9990000".into(), // $9.99
                asset: None,
                facilitator: Some("https://x402.org/facilitator".into()),
            })],
            licensing: LicensingTerms {
                model: "perpetual".into(),
                max_runs: None,
                valid_days: None,
            },
        };

        assert_eq!(metadata.price_display(), "$9.99");
    }
}
