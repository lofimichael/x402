//! Test executable that prints a verification message to stdout.
//!
//! Used for testing the x402 protection cycle:
//! 1. Protect this binary with CLI
//! 2. Decrypt with Rust stub
//! 3. Execute and verify stdout contains "X402_TEST_OK"
//!
//! Build: cargo build --release --bin test-hello
//! Run:   ./target/release/test-hello
//! Expected output: X402_TEST_OK

fn main() {
    println!("X402_TEST_OK");
}
