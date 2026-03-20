//! Payment acquisition flow
//!
//! Handles prompting the user for payment and processing the result.

use crate::{
    crypto::derive_decryption_key,
    license::cache_license_with_tx,
    metadata::ProtectionMetadata,
    x402::{format_requirements, X402Client},
    StubError, StubResult,
};
use std::io::{self, Write};

/// Acquire payment for a protected file
///
/// This function:
/// 1. Displays payment requirements to the user
/// 2. Opens a payment page in the browser (or prompts for manual entry)
/// 3. Waits for payment confirmation
/// 4. Verifies and settles the payment
/// 5. Returns the decryption key
pub fn acquire_payment(metadata: &ProtectionMetadata) -> StubResult<Vec<u8>> {
    // Display payment information
    println!("{}", format_requirements(metadata));

    // Determine payment method based on environment
    let payment_result = if std::env::var("X402_PAYMENT_PAYLOAD").is_ok() {
        // Payment payload provided via environment (for automated/testing)
        acquire_from_env(metadata)
    } else if can_open_browser() {
        // Open browser for payment
        acquire_via_browser(metadata)
    } else {
        // Manual entry fallback
        acquire_manual(metadata)
    };

    payment_result
}

/// Check if we can open a browser
fn can_open_browser() -> bool {
    // Check if we're in a graphical environment
    #[cfg(target_os = "windows")]
    {
        true // Windows usually has a browser
    }

    #[cfg(target_os = "macos")]
    {
        true // macOS usually has a browser
    }

    #[cfg(target_os = "linux")]
    {
        // Check for DISPLAY or WAYLAND_DISPLAY
        std::env::var("DISPLAY").is_ok() || std::env::var("WAYLAND_DISPLAY").is_ok()
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        false
    }
}

/// Acquire payment from environment variable
fn acquire_from_env(metadata: &ProtectionMetadata) -> StubResult<Vec<u8>> {
    let payload = std::env::var("X402_PAYMENT_PAYLOAD")
        .map_err(|_| StubError::PaymentFailed("X402_PAYMENT_PAYLOAD not set".into()))?;

    process_payment(&payload, metadata)
}

/// Acquire payment via browser
fn acquire_via_browser(metadata: &ProtectionMetadata) -> StubResult<Vec<u8>> {
    // Build payment URL
    let payment_url = build_payment_url(metadata);

    println!("\nOpening payment page in browser...");
    println!("URL: {}\n", payment_url);

    // Try to open browser
    if let Err(e) = open_url(&payment_url) {
        println!("Could not open browser: {}", e);
        println!("Please open the URL manually.");
    }

    // Wait for user to complete payment and enter the proof
    println!("After completing payment, paste the payment proof below:");
    println!("(or type 'cancel' to abort)\n");

    let payload = read_payment_proof()?;

    process_payment(&payload, metadata)
}

/// Acquire payment via manual entry
fn acquire_manual(metadata: &ProtectionMetadata) -> StubResult<Vec<u8>> {
    println!("\nTo pay, visit the following URL:");
    println!("{}\n", build_payment_url(metadata));

    println!("After completing payment, paste the payment proof below:");
    println!("(or type 'cancel' to abort)\n");

    let payload = read_payment_proof()?;

    process_payment(&payload, metadata)
}

/// Build payment URL
fn build_payment_url(metadata: &ProtectionMetadata) -> String {
    // Build a URL that can be used to make the payment
    // This could be a Coinbase Commerce page, a custom payment page, etc.

    let req = &metadata.requirements;

    // URL-encode parameters
    let params = format!(
        "payTo={}&amount={}&network={}&resource={}&description={}",
        req.pay_to,
        req.max_amount_required,
        req.network,
        urlencoding::encode(&req.resource),
        urlencoding::encode(&req.description),
    );

    // Use a payment portal (this would be configured in production)
    format!("https://x402.org/pay?{}", params)
}

/// Open URL in default browser
fn open_url(url: &str) -> StubResult<()> {
    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .spawn()
            .map_err(|e| StubError::Io(e.to_string()))?;
    }

    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(url)
            .spawn()
            .map_err(|e| StubError::Io(e.to_string()))?;
    }

    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("xdg-open")
            .arg(url)
            .spawn()
            .map_err(|e| StubError::Io(e.to_string()))?;
    }

    Ok(())
}

/// Read payment proof from stdin
fn read_payment_proof() -> StubResult<String> {
    print!("Payment proof: ");
    io::stdout()
        .flush()
        .map_err(|e| StubError::Io(e.to_string()))?;

    let mut input = String::new();
    io::stdin()
        .read_line(&mut input)
        .map_err(|e| StubError::Io(e.to_string()))?;

    let input = input.trim();

    if input.eq_ignore_ascii_case("cancel") {
        return Err(StubError::UserCancelled);
    }

    if input.is_empty() {
        return Err(StubError::PaymentFailed("No payment proof provided".into()));
    }

    Ok(input.to_string())
}

/// Process payment proof and return decryption key
fn process_payment(payload: &str, metadata: &ProtectionMetadata) -> StubResult<Vec<u8>> {
    println!("\nVerifying payment...");

    // Create x402 client
    let client = X402Client::from_metadata(metadata);

    // Verify and settle
    let transaction_hash = client.verify_and_settle(payload, metadata)?;

    println!("Payment verified! Transaction: {}", &transaction_hash[..16]);

    // Derive decryption key from transaction hash
    let key = derive_decryption_key(&transaction_hash, &metadata.original_hash)?;

    // Cache the license
    cache_license_with_tx(metadata, &key, &transaction_hash)?;

    println!("License cached successfully.\n");

    Ok(key.to_vec())
}

/// Simple URL encoding module (to avoid external dependency)
mod urlencoding {
    pub fn encode(s: &str) -> String {
        let mut result = String::new();
        for c in s.chars() {
            match c {
                'A'..='Z' | 'a'..='z' | '0'..='9' | '-' | '_' | '.' | '~' => {
                    result.push(c);
                }
                ' ' => result.push('+'),
                _ => {
                    for b in c.to_string().as_bytes() {
                        result.push_str(&format!("%{:02X}", b));
                    }
                }
            }
        }
        result
    }
}
