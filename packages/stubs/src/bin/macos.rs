//! macOS Mach-O Stub Entry Point
//!
//! This is the entry point for x402-protected macOS executables.

fn main() {
    #[cfg(target_os = "macos")]
    {
        macos_main();
    }

    #[cfg(not(target_os = "macos"))]
    {
        eprintln!("Error: This stub is only for macOS.");
        eprintln!("       Use x402-stub-windows or x402-stub-linux for other platforms.");
        std::process::exit(1);
    }
}

#[cfg(target_os = "macos")]
fn macos_main() {
    use x402_stub::{run, StubError};

    // Set up panic handler
    std::panic::set_hook(Box::new(|panic_info| {
        eprintln!("\n\u{274c} x402 Protection Error");
        eprintln!("   An unexpected error occurred.");
        if let Some(message) = panic_info.payload().downcast_ref::<&str>() {
            eprintln!("   Details: {}", message);
        }
        eprintln!("\n   Please contact the software vendor for support.\n");
    }));

    // Run the stub
    match run() {
        Ok(()) => {}
        Err(e) => {
            handle_error(e);
            std::process::exit(1);
        }
    }
}

#[cfg(target_os = "macos")]
fn handle_error(error: x402_stub::StubError) {
    use x402_stub::StubError;

    eprintln!("\n\u{256d}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{256e}");
    eprintln!("\u{2502}              x402 Payment Required                          \u{2502}");
    eprintln!("\u{2570}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{256f}\n");

    match error {
        StubError::UserCancelled => {
            eprintln!("   Payment cancelled by user.");
        }
        StubError::PaymentFailed(msg) => {
            eprintln!("   Payment verification failed: {}", msg);
            eprintln!("\n   Please try again or contact support.");
        }
        StubError::NetworkError(msg) => {
            eprintln!("   Network error: {}", msg);
            eprintln!("\n   Please check your internet connection and try again.");
        }
        StubError::HardwareMismatch(msg) => {
            eprintln!("   License error: {}", msg);
            eprintln!("\n   This license was acquired on a different computer.");
            eprintln!("   Each computer requires its own license.");
        }
        StubError::LicenseError(msg) => {
            eprintln!("   License error: {}", msg);
        }
        StubError::DecryptionFailed(msg) => {
            eprintln!("   Decryption failed: {}", msg);
            eprintln!("\n   The file may be corrupted or the payment was invalid.");
        }
        StubError::InvalidMetadata(msg) => {
            eprintln!("   Invalid file: {}", msg);
            eprintln!("\n   This file does not appear to be a valid x402-protected executable.");
        }
        StubError::ExecutionError(msg) => {
            eprintln!("   Execution error: {}", msg);
        }
        StubError::Io(msg) => {
            eprintln!("   I/O error: {}", msg);
        }
    }

    // macOS-specific note about Gatekeeper
    eprintln!("   Note: If you see a Gatekeeper warning, right-click the app");
    eprintln!("   and select 'Open' to bypass the security prompt.\n");
}
