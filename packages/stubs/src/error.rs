//! Error types for the x402 stub

use std::fmt;

/// Errors that can occur in the stub
#[derive(Debug)]
pub enum StubError {
    /// I/O error (file operations)
    Io(String),

    /// Metadata not found or invalid
    InvalidMetadata(String),

    /// Decryption failed
    DecryptionFailed(String),

    /// Payment verification failed
    PaymentFailed(String),

    /// License cache error
    LicenseError(String),

    /// Network error
    NetworkError(String),

    /// Execution error
    ExecutionError(String),

    /// Hardware fingerprint mismatch
    HardwareMismatch(String),

    /// User cancelled
    UserCancelled,
}

impl fmt::Display for StubError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StubError::Io(msg) => write!(f, "I/O error: {}", msg),
            StubError::InvalidMetadata(msg) => write!(f, "Invalid metadata: {}", msg),
            StubError::DecryptionFailed(msg) => write!(f, "Decryption failed: {}", msg),
            StubError::PaymentFailed(msg) => write!(f, "Payment failed: {}", msg),
            StubError::LicenseError(msg) => write!(f, "License error: {}", msg),
            StubError::NetworkError(msg) => write!(f, "Network error: {}", msg),
            StubError::ExecutionError(msg) => write!(f, "Execution error: {}", msg),
            StubError::HardwareMismatch(msg) => write!(f, "Hardware mismatch: {}", msg),
            StubError::UserCancelled => write!(f, "User cancelled"),
        }
    }
}

impl std::error::Error for StubError {}

impl From<std::io::Error> for StubError {
    fn from(err: std::io::Error) -> Self {
        StubError::Io(err.to_string())
    }
}

impl From<serde_json::Error> for StubError {
    fn from(err: serde_json::Error) -> Self {
        StubError::InvalidMetadata(err.to_string())
    }
}

impl From<aes_gcm::Error> for StubError {
    fn from(_: aes_gcm::Error) -> Self {
        StubError::DecryptionFailed("AES-GCM error".into())
    }
}

impl From<ureq::Error> for StubError {
    fn from(err: ureq::Error) -> Self {
        StubError::NetworkError(err.to_string())
    }
}
