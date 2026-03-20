# x402-sign

> Transform any executable into a payment-protected binary using x402 micropayments.

**x402-sign** embeds blockchain payment verification into executables. Protected files refuse to run until the user pays, with the payment verified on-chain. Zero protocol fees, $0.001 minimum, 2-second settlement.

## How It Works

```
┌────────────────────────────────────────────────────────┐
│              PROTECTED EXECUTABLE                       │
├────────────────────────────────────────────────────────┤
│  1. Loader Stub checks for valid license               │
│  2. If no license: prompts for x402 payment            │
│  3. User signs EIP-712 authorization                   │
│  4. Facilitator verifies payment on blockchain         │
│  5. Decryption key derived from transaction            │
│  6. Payload decrypts IN MEMORY (never on disk)         │
│  7. Original program executes                          │
├────────────────────────────────────────────────────────┤
│  [AES-256-GCM Encrypted Original Binary]               │
└────────────────────────────────────────────────────────┘
```

## Packages

| Package | npm | Description |
|---------|-----|-------------|
| [`@x402-sign/cli`](https://www.npmjs.com/package/@x402-sign/cli) | [![npm](https://img.shields.io/npm/v/@x402-sign/cli)](https://www.npmjs.com/package/@x402-sign/cli) | CLI tool — protect, inspect, verify executables |
| [`@x402-sign/core`](https://www.npmjs.com/package/@x402-sign/core) | [![npm](https://img.shields.io/npm/v/@x402-sign/core)](https://www.npmjs.com/package/@x402-sign/core) | Core library — crypto, types, x402 client |

## Quick Start

```bash
# Install the CLI
npm install -g @x402-sign/cli

# Protect an executable
x402-sign protect \
  --input myapp.exe \
  --pay-to 0x1234567890abcdef1234567890abcdef12345678 \
  --price 9.99 \
  --network base

# Inspect a protected file
x402-sign inspect myapp-protected.exe

# Check license status
x402-sign verify myapp-protected.exe
```

### Use as a library

```bash
npm install @x402-sign/core
```

```typescript
import { deriveEncryptionKey, hash } from "@x402-sign/core/crypto";
import { X402Client } from "@x402-sign/core/client";
import type { ProtectionMetadata, PaymentRequirements } from "@x402-sign/core/types";
```

## Why x402-sign?

| Feature | x402-sign | Traditional DRM |
|---------|--------------|-----------------|
| **License Server** | None (blockchain) | Required |
| **Protocol Fees** | 0% | 2-3% + fixed |
| **Minimum Price** | $0.001 | $0.50+ |
| **Settlement** | ~2 seconds | Days |
| **Registration** | None | Required |
| **Copy Protection** | Hardware-bound | Server-bound |

## Copy Protection

**Q: What if someone copies the protected file?**

The protected file **never contains decrypted data**. The file is identical before and after payment - only a hardware-bound license cache enables decryption.

```
COPY FILE ONLY     → No license cache → Must pay
COPY FILE + CACHE  → Cache encrypted for OLD machine → Must pay
```

See [Copy Protection Deep Dive](docs/copy-protection.md) for details.

## Architecture

```
x402-sign/
├── packages/
│   ├── core/           # Types, x402 client, crypto
│   ├── cli/            # Command-line tool
│   └── stubs/          # Rust loader stubs (PE/ELF/Mach-O)
├── examples/
└── docs/
```

## Supported Platforms

| Platform | Format | Status |
|----------|--------|--------|
| Windows | PE | ✅ Parser complete |
| Linux | ELF | ✅ Parser complete |
| macOS | Mach-O | ✅ Parser complete |

## Supported Networks

- **Base** (mainnet) - Low fees, recommended
- **Base Sepolia** (testnet) - Development
- **Ethereum** - Higher fees, maximum decentralization

## Development

```bash
# Clone
git clone https://github.com/michael/x402-sign
cd x402-sign

# Install dependencies
npm install

# Build
npm run build

# Test
npm test
```

## How x402 Works

x402 is an open protocol that activates the dormant HTTP 402 "Payment Required" status code:

1. Client requests resource
2. Server returns `402` with payment requirements
3. Client signs EIP-712 payment authorization
4. Client retries with `X-PAYMENT` header
5. Facilitator verifies signature & settles on-chain
6. Server returns resource

Learn more: [x402.org](https://x402.org) | [Coinbase x402](https://github.com/coinbase/x402)

## Security Model

### Protected Against
- ✅ Simple file copying (payload encrypted)
- ✅ License sharing (hardware-bound)
- ✅ Offline cracking (key from blockchain)
- ✅ Replay attacks (nonces)
- ✅ MITM (TLS + blockchain finality)

### Industry-Standard Limitations
- ⚠️ Memory dumping (same as Denuvo, Steam, etc.)
- ⚠️ Determined reverse engineering (arms race)

## Roadmap

- [x] Core types & crypto
- [x] PE/ELF/Mach-O parsers
- [x] CLI tool
- [x] License caching
- [x] Rust loader stubs (cross-platform)
- [x] Metadata v2 JSON Schema
- [ ] Ed25519 developer signing (Phase 1)
- [ ] Multi-protocol payments — Solana, Stripe MPP (Phase 2)
- [ ] On-chain developer registry (Phase 3)
- [ ] MCP tool payment gating (Phase 4)

## License

MIT

## Links

- [x402 Protocol](https://x402.org)
- [Coinbase x402](https://github.com/coinbase/x402)
- [HTTP 402 Spec](https://developer.mozilla.org/en-US/docs/Web/HTTP/Status/402)
