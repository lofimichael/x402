//! x402 Protocol Client
//!
//! Handles communication with x402 facilitators for payment verification.

use crate::{metadata::ProtectionMetadata, StubError, StubResult};
use serde::{Deserialize, Serialize};

/// Verification request to facilitator
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyRequest {
    /// Base64-encoded payment payload
    pub payload: String,

    /// Payment requirements
    pub requirements: serde_json::Value,
}

/// Verification response from facilitator
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyResponse {
    /// Whether payment is valid
    pub valid: bool,

    /// Error message if invalid
    pub error: Option<String>,

    /// Transaction hash if settled
    pub transaction_hash: Option<String>,

    /// Block number
    pub block_number: Option<u64>,
}

/// Settlement response from facilitator
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettleResponse {
    /// Whether settlement succeeded
    pub success: bool,

    /// Transaction hash
    pub transaction_hash: String,

    /// Block number
    pub block_number: u64,
}

/// x402 Client for facilitator communication
pub struct X402Client {
    facilitator_url: String,
    timeout: std::time::Duration,
}

impl X402Client {
    /// Create a new x402 client
    pub fn new(facilitator_url: &str) -> Self {
        Self {
            facilitator_url: facilitator_url.to_string(),
            timeout: std::time::Duration::from_secs(30),
        }
    }

    /// Create client from metadata (uses first x402 payment's facilitator URL)
    pub fn from_metadata(metadata: &ProtectionMetadata) -> Self {
        let url = metadata
            .facilitator_url()
            .unwrap_or("https://x402.org/facilitator");
        Self::new(url)
    }

    /// Verify a payment with the facilitator
    pub fn verify_payment(
        &self,
        payload: &str,
        metadata: &ProtectionMetadata,
    ) -> StubResult<VerifyResponse> {
        let url = format!("{}/verify", self.facilitator_url);

        let request = VerifyRequest {
            payload: payload.to_string(),
            requirements: serde_json::to_value(&metadata.payments)
                .map_err(|e| StubError::PaymentFailed(e.to_string()))?,
        };

        let response: VerifyResponse = ureq::post(&url)
            .timeout(self.timeout)
            .send_json(&request)
            .map_err(|e| StubError::NetworkError(format!("Verification request failed: {}", e)))?
            .into_json()
            .map_err(|e| StubError::PaymentFailed(format!("Invalid response: {}", e)))?;

        Ok(response)
    }

    /// Settle a payment (execute on-chain)
    pub fn settle_payment(
        &self,
        payload: &str,
        metadata: &ProtectionMetadata,
    ) -> StubResult<SettleResponse> {
        let url = format!("{}/settle", self.facilitator_url);

        let request = VerifyRequest {
            payload: payload.to_string(),
            requirements: serde_json::to_value(&metadata.payments)
                .map_err(|e| StubError::PaymentFailed(e.to_string()))?,
        };

        let response: SettleResponse = ureq::post(&url)
            .timeout(self.timeout)
            .send_json(&request)
            .map_err(|e| StubError::NetworkError(format!("Settlement request failed: {}", e)))?
            .into_json()
            .map_err(|e| StubError::PaymentFailed(format!("Invalid response: {}", e)))?;

        if !response.success {
            return Err(StubError::PaymentFailed("Settlement failed".into()));
        }

        Ok(response)
    }

    /// Verify and settle a payment
    pub fn verify_and_settle(
        &self,
        payload: &str,
        metadata: &ProtectionMetadata,
    ) -> StubResult<String> {
        // First verify
        let verify_response = self.verify_payment(payload, metadata)?;

        if !verify_response.valid {
            return Err(StubError::PaymentFailed(
                verify_response
                    .error
                    .unwrap_or_else(|| "Invalid payment".into()),
            ));
        }

        // Then settle
        let settle_response = self.settle_payment(payload, metadata)?;

        Ok(settle_response.transaction_hash)
    }
}

/// Build payment requirements display string
pub fn format_requirements(metadata: &ProtectionMetadata) -> String {
    let pay_to = metadata
        .first_x402_payment()
        .map(|p| p.pay_to.as_str())
        .unwrap_or("N/A");

    format!(
        r#"
Payment Required
================
Amount:   {} USDC
Network:  {}
Pay To:   {}
Resource: {}
License:  {}
"#,
        metadata.price_display(),
        metadata.network_display(),
        pay_to,
        &metadata.resource,
        &metadata.licensing.model,
    )
}
