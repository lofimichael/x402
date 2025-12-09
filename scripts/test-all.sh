#!/bin/bash
set -e

echo "╔══════════════════════════════════════════════╗"
echo "║       x402-protect Full Test Suite           ║"
echo "╚══════════════════════════════════════════════╝"

cd "$(dirname "$0")/.."

echo ""
echo "📦 Phase 1: Building TypeScript packages..."
npm run build

echo ""
echo "🦀 Phase 2: Building Rust stubs..."
cd packages/stubs && cargo build --release
cd ../..

echo ""
echo "🧪 Phase 3: Running Core tests..."
npm run test --workspace=@x402-protect/core

echo ""
echo "🔧 Phase 4: Running CLI tests..."
npm run test --workspace=@x402-protect/cli

echo ""
echo "⚙️ Phase 5: Running Rust tests..."
cd packages/stubs && cargo test
cd ../..

echo ""
echo "╔══════════════════════════════════════════════╗"
echo "║         ✅ All tests passed!                 ║"
echo "╚══════════════════════════════════════════════╝"
