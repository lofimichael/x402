# CLAUDE.md — x402-sign

Blockchain-verified executable protection system. Monorepo with TypeScript packages and Rust loader stubs.

## Monorepo Layout

- `packages/core` — **@x402-sign/core**: Types, crypto (SHA-256, AES-256-GCM, HKDF), Ed25519 signing, x402 payment client, license caching
- `packages/cli` — **@x402-sign/cli**: CLI tool (`protect`, `inspect`, `verify`, `keygen`, `info` commands). Uses commander.js, chalk, ora
- `packages/stubs` — **x402-stub** (Rust): Cross-platform loader stubs for PE/ELF/Mach-O. Same crypto algorithms, cross-tested with TS
- `schemas/` — JSON schemas (metadata v2 is the target: `schemas/metadata-v2.schema.json`)

## Build

```bash
npm run build              # Build TS packages (core then cli)
npm run build:all          # Build everything (TS + Rust)
cd packages/stubs && cargo build --release  # Rust stubs only
```

## Test

```bash
npm run test --workspace=@x402-sign/core   # Core tests (vitest)
npm run test --workspace=@x402-sign/cli    # CLI tests (vitest)
cd packages/stubs && cargo test            # Rust tests
bash scripts/test-all.sh                   # Full suite (build + all tests)
npm run test:coverage                      # With coverage
```

## Lint / Type Check

```bash
npm run lint       # ESLint
npm run typecheck  # TypeScript type checking
```

## Architecture

- **ESM throughout** — all packages use `"type": "module"` in package.json
- **Protected binary format**: `[original binary][magic "x402"][metadata length LE u32][metadata JSON][encrypted payload]`
- **License cache**: `~/.x402-licenses/{fileHash}/license.json`
- **Hardware fingerprinting** for machine-bound licenses
- **CI**: GitHub Actions — TS tests, Rust tests (multi-platform matrix), crypto compat, integration, security audit

## Metadata (v2)

Schema source of truth: `schemas/metadata-v2.schema.json`. Key fields:
- `version: 2`, `magic: "x402"`, `resource` (top-level)
- `payments[]` — array of payment entries (x402 on-chain or Stripe MPP)
- `signature` — Ed25519 over JCS-canonicalized metadata (RFC 8785)
- `licensing` — model (perpetual/pay-per-run/subscription), maxRuns, validDays

## Ed25519 Signing

- **TS**: `@noble/ed25519` v3 — `generateKeypair()`, `signMetadata()`, `verifyMetadataSignature()`
- **Rust**: stubs verify-only (signing is CLI/core responsibility)
- **JCS**: RFC 8785 canonicalization before signing — signature field excluded from signed payload
- Sign metadata **after** `encryptedPayloadOffset` is finalized

## Crypto Compatibility (Critical)

TypeScript and Rust implement identical cryptographic operations. They **must** stay in sync.

- **Key derivation**: HKDF-SHA256
- **Encryption**: AES-256-GCM
- **TS libs**: @noble/hashes, @noble/ciphers
- **Rust crates**: sha2, aes-gcm, hkdf
- **Cross-language test vectors**: `packages/*/tests/fixtures/crypto-vectors.json` — keep these in sync when changing crypto logic

### Shared Constants (TS and Rust)

```
X402_MAGIC = [0x78, 0x34, 0x30, 0x32]   # ASCII "x402"
HKDF_INFO  = "x402-sign-v1"
```

## Conventions

- **Package names**: @x402-sign/core, @x402-sign/cli
- **TS**: camelCase
- **Rust**: snake_case with `#[serde(rename_all = "camelCase")]` for JSON compat
- **Node**: >= 18.0.0
- **Rust edition**: 2021
