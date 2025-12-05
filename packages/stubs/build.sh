#!/bin/bash
# Build x402 loader stubs for all platforms

set -e

echo "Building x402 loader stubs..."

# Build for current platform
echo "Building for current platform..."
cargo build --release

# Cross-compile for other platforms (requires cross-compilation toolchains)

# Windows (from Linux/macOS)
if command -v x86_64-w64-mingw32-gcc &> /dev/null; then
    echo "Building for Windows x64..."
    cargo build --release --target x86_64-pc-windows-gnu --bin x402-stub-windows
fi

# Linux (from macOS/Windows)
if [[ "$OSTYPE" != "linux"* ]] && command -v x86_64-linux-gnu-gcc &> /dev/null; then
    echo "Building for Linux x64..."
    cargo build --release --target x86_64-unknown-linux-gnu --bin x402-stub-linux
fi

# macOS (only from macOS due to SDK requirements)
if [[ "$OSTYPE" == "darwin"* ]]; then
    echo "Building for macOS (current arch)..."
    cargo build --release --bin x402-stub-macos

    # Build for both architectures if possible
    if rustup target list --installed | grep -q "aarch64-apple-darwin"; then
        echo "Building for macOS arm64..."
        cargo build --release --target aarch64-apple-darwin --bin x402-stub-macos
    fi

    if rustup target list --installed | grep -q "x86_64-apple-darwin"; then
        echo "Building for macOS x64..."
        cargo build --release --target x86_64-apple-darwin --bin x402-stub-macos
    fi
fi

echo ""
echo "Build complete! Stubs are in target/release/"
echo ""
echo "To use the stubs:"
echo "  1. Copy the appropriate stub binary to packages/stubs/prebuilt/"
echo "  2. The CLI will embed the stub when protecting executables"
echo ""

# List built artifacts
echo "Built artifacts:"
find target -name "x402-stub*" -type f -executable 2>/dev/null || find target -name "x402-stub*.exe" -type f 2>/dev/null || echo "  (build artifacts not found)"
