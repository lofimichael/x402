# x402-protect

> Transform any executable into a payment-protected binary using x402 micropayments.

**x402-protect** embeds blockchain payment verification into executables. Protected files refuse to run until the user pays, with the payment verified on-chain. Zero protocol fees, $0.001 minimum, 2-second settlement.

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

## Quick Start

```bash
# Install
npm install -g @x402-protect/cli

# Protect an executable
x402-protect protect \
  --input myapp.exe \
  --pay-to 0x1234567890abcdef1234567890abcdef12345678 \
  --price 9.99 \
  --network base

# Inspect a protected file
x402-protect inspect myapp-protected.exe

# Check license status
x402-protect verify myapp-protected.exe
```

## Why x402-protect?

| Feature | x402-protect | Traditional DRM |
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
x402-protect/
├── packages/
│   ├── core/           # Types, x402 client, crypto
│   ├── cli/            # Command-line tool
│   └── stubs/          # Rust loader stubs (TODO)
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
git clone https://github.com/michael/x402-protect
cd x402-protect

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
- [ ] Rust loader stubs
- [ ] Anti-debug techniques
- [ ] GUI application
- [ ] npm/pip/cargo publish

## License

MIT

## Links

- [x402 Protocol](https://x402.org)
- [Coinbase x402](https://github.com/coinbase/x402)
- [HTTP 402 Spec](https://developer.mozilla.org/en-US/docs/Web/HTTP/Status/402)
