//! Minimal test executable that exits with code 42.
//!
//! Used for testing the x402 protection cycle:
//! 1. Protect this binary with CLI
//! 2. Decrypt with Rust stub
//! 3. Execute and verify exit code is 42
//!
//! Build: cargo build --release --bin test-exit42
//! Run:   ./target/release/test-exit42; echo $?
//! Expected output: 42

fn main() {
    std::process::exit(42);
}
