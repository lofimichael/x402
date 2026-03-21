# TODOS

Items deferred from CEO Plan Review (2026-03-20) and Eng Review (2026-03-21).
See: `~/.gstack/projects/lofimichael-x402/ceo-plans/2026-03-20-x402-sign-platform.md`

## P1

*All P1 items completed in v0.1.4.0.*

## P2

### World AgentKit Integration
- **What:** Integrate proof-of-human verification into identity requirements layer
- **Why:** Anti-Sybil protection. Metadata v2 schema has `identity.requireHuman` hook designed.
- **Effort:** S-M (CC: ~1 hour)
- **Depends on:** AgentKit API stabilization (est. Q2 2026)
- **Context:** Rust stub checks AgentKit proof, CLI supports `--require-human` flag

### Trusted Timestamping for Signatures
- **What:** Add trusted timestamps (RFC 3161 TSA or on-chain tx) so signedAt can't be backdated
- **Why:** Self-asserted signedAt is meaningless under key compromise. Trusted timestamps make revocation meaningful.
- **Effort:** S (CC: ~30 min)
- **Depends on:** Registry (Phase 3)
- **Context:** Signatures before compromise stay valid, signatures after are rejected. On-chain timestamp costs ~$0.001 on Base.

### UUPS Proxy Simplification Review
- **What:** Before Phase 3 contract deploy, evaluate immutable contract + migration path vs UUPS proxy
- **Why:** UUPS adds governance risk to the trust anchor (Codex review finding). Simpler trust model if immutable.
- **Effort:** S (CC: ~20 min analysis)
- **Depends on:** Phase 3 contract implementation
- **Context:** Current decision is UUPS. Re-evaluate when implementing.

### AP2 Mandate Support
- **What:** Validate Google AP2 cryptographic mandates as a PaymentProvider
- **Why:** 60+ partner ecosystem (Visa, MC, PayPal). Fiat-native enterprise path.
- **Effort:** M (CC: ~2 hours)
- **Depends on:** AP2 production SDK availability
- **Context:** `providers/ap2.ts` in the PaymentProvider abstraction

### Publish GitHub Action to Marketplace
- **What:** Publish the x402-sign GitHub Action so other repos can `uses: lofimichael/x402@v0.2.0`
- **Why:** Without publishing, the GitHub Action is just an example in this repo. Other repos can't use it.
- **Effort:** S (CC: ~15 min)
- **Depends on:** Signing PR landed + npm published

### GitHub Resolver Response Caching
- **What:** Add in-memory TTL cache for GitHub keys.json responses during batch verification
- **Why:** GitHub rate limits are 60/hr unauthenticated. Verifying 10+ files from same developer hits limits.
- **Effort:** S (CC: ~10 min)
- **Depends on:** GitHub resolver implemented

## P3

### Package Manager Plugins
- **What:** npm, pip, cargo plugins that verify x402-sign signatures at install time
- **Why:** Meet developers where they are. Signing is only valuable with frictionless verification.
- **Effort:** L (CC: ~4 hours total across all three)
- **Depends on:** Core library + registry shipped
- **Context:** Plugins call `@x402-sign/core` to verify signatures against the registry

## Completed

### Create CLAUDE.md
- **Completed:** v0.1.4.0 (2026-03-21)

### v2 Metadata Type Migration (Clean Break)
- **Completed:** v0.1.4.0 (2026-03-21)

### Ed25519 Signing Implementation
- **Completed:** v0.1.4.0 (2026-03-21)

### File Locking for License Cache (Pay-Per-Run)
- **Completed:** v0.1.4.0 (2026-03-21)

### License Enforcement (Pay-Per-Run + Subscription)
- **Completed:** v0.1.5.0 (2026-03-21)

### Signature Verification in Consumers
- **Completed:** v0.1.5.0 (2026-03-21)

### Verify Subcommands (license + signature)
- **Completed:** v0.1.5.0 (2026-03-21)

### keygen --ci (GitHub Actions Workflow)
- **Completed:** v0.1.5.0 (2026-03-21)

### whoami Command
- **Completed:** v0.1.5.0 (2026-03-21)

### Schema Validation Tests
- **Completed:** v0.1.5.0 (2026-03-21)
