# Changelog

All notable changes to this project will be documented in this file.

## [0.1.4.1] - 2026-03-21

### Fixed
- Sign metadata after finalizing `encryptedPayloadOffset` — previously signed with placeholder value 0, causing signature verification to fail on the written binary (Codex review finding)

## [0.1.4.0] - 2026-03-21

### Added
- **v2 Metadata Schema**: Clean break from v1. Metadata now uses `payments[]` array (multi-protocol), top-level `resource`, `licensing` terms (perpetual/pay-per-run/subscription), and optional `identity` requirements
- **Ed25519 Developer Signing**: `x402-sign keygen` generates Ed25519 keypairs; `--signing-key` flag on protect signs metadata with JCS canonicalization (RFC 8785); `verifyMetadataSignature()` for verification
- **File Locking for License Cache**: Advisory file locks prevent race conditions when concurrent executions read/write the license cache (critical for pay-per-run model)
- **CLAUDE.md**: Project onboarding doc with monorepo layout, build/test commands, architecture notes, crypto compatibility requirements
- CLI flags: `--license-model`, `--max-runs`, `--valid-days`, `--resource`, `--signing-key`
- Signing module: `generateKeypair()`, `signMetadata()`, `verifyMetadataSignature()`, `jcsCanonicalize()`, `getPublicKey()`
- `PaymentX402`, `PaymentMpp`, `PaymentEntry`, `SignatureMetadata`, `LicensingTerms` types
- 20 new signing tests (keygen, sign, verify, tamper detection, JCS canonicalization)

### Changed
- `ProtectionMetadata.version` from 1 to 2
- `magic` from `Uint8Array` to `"x402"` string
- `requirements` + `facilitator` replaced by `payments[]` array with protocol-specific entries
- `resource` moved from inside requirements to top-level
- AAD construction simplified to `{version, resource, originalHash}`
- Rust metadata structs updated for v2 with `PaymentEntry` enum and helper methods
- Rust `fs2` crate added for cross-platform exclusive file locking

### Removed
- v1 `PaymentRequirements` from `ProtectionMetadata` (still used by x402 HTTP client)
- v1 single `facilitator` field (now per-payment-entry)

## [0.1.3.0] - 2026-03-21

### Added
- Eng review decisions incorporated into platform design doc (verify subcommands, CI keygen flow, key file permissions, shared binary parser)
- Two new P2 TODOs: GitHub Action marketplace publishing, resolver response caching
- `payments.minItems: 0` behavioral requirements for free-tier signing documented
- CI signing flow documented as two-phase (manual setup + automated release)
- `::add-mask::` local caveat documented for keygen --ci

### Changed
- Design doc updated: Rust stubs verify-only (no signing), verify split into license/signature subcommands
- Cross-language scope clarified: TS signs, Rust verifies

## [0.1.2.0] - 2026-03-20

### Fixed
- CI: Add `@vitest/coverage-v8` dependency for coverage reporting
- CI: Add `Win32_System_Diagnostics_Debug` feature for Windows PE loader
- CI: Fix PE struct type conflict (specific import vs wildcard)
- CI: Add `#[allow(non_snake_case)]` on Windows PE structs for clippy
- CI: Fix redundant cast, function pointer cast, and unused Result in PE loader

### Added
- npm package badges and library usage docs in README

## [0.1.1.0] - 2026-03-20

### Added
- Design document for x402-sign universal signing + payment platform
- Metadata v2 JSON Schema (`schemas/metadata-v2.schema.json`) as single source of truth
- TODOS.md with prioritized deferred work items (P1-P3)
- ESLint configuration for TypeScript packages
- VERSION and CHANGELOG files

### Changed
- Renamed `@x402-protect` to `@x402-sign` across entire codebase (clean break from v1)
- HKDF key derivation constant updated from `x402-protect-v1` to `x402-sign-v1`
- Regenerated crypto test vectors for new HKDF constant
- Build script now explicitly orders core before CLI (fixes workspace dependency)

### Fixed
- CI: Use correct `dtolnay/rust-toolchain` action name
- CI: Build `@x402-sign/core` before `@x402-sign/cli` to resolve type declarations
- CI: Resolve cross-platform Rust test failures (formatting, clippy)
- TypeScript: Add exhaustive switch checks in `parsers/index.ts` (fixes TS2366)
- Applied `rustfmt` to all Rust source files for consistent formatting
