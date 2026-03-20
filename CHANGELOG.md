# Changelog

All notable changes to this project will be documented in this file.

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
