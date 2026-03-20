# x402-sign — Universal Signing + Payment Platform for the Agentic Web

> CEO Plan Review: 2026-03-20 | Mode: SCOPE EXPANSION | Status: CLEAR
> Branch: lofimichael/x402-app-signing

## Vision

### The Problem

The agentic web needs a trust layer for software. When an AI agent encounters software — an executable, an npm package, an MCP tool, a Docker image — it needs to answer three questions:

1. **Who made this?** (Developer identity)
2. **Is it safe?** (Verification)
3. **What does it cost?** (Payment)

Today, no system combines all three. Traditional code signing (Apple, Microsoft) proves identity but has no payment layer. x402/MPP enable payment but have no developer identity. The gap is the opportunity.

### The 10x Vision

x402-sign becomes the **universal trust layer for software in the agentic economy**. Any software artifact — executables, packages, MCP tools, WASM modules — can be signed, monetized, and verified in one seamless flow. Developers sign and publish. Agents discover, verify, and pay. The developer sees revenue in their Stripe dashboard AND on-chain.

**This is the missing App Store for the open internet** — decentralized, protocol-agnostic, agent-native.

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                        @x402-sign MONOREPO                          │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│  ┌──────────────┐  ┌──────────────┐  ┌───────────────────┐        │
│  │ @x402-sign/  │  │ @x402-sign/  │  │ @x402-sign/       │        │
│  │ core         │  │ cli          │  │ mcp               │        │
│  │              │  │              │  │                   │        │
│  │ - crypto     │  │ - keygen     │  │ - middleware      │        │
│  │ - types      │  │ - sign       │  │ - payment gate    │        │
│  │ - signing    │←─│ - protect    │  │ - tool registry   │        │
│  │ - license    │  │ - inspect    │  │                   │        │
│  │ - registry   │  │ - verify     │  └───────┬───────────┘        │
│  │ - providers/ │  │ - audit      │          │                    │
│  │   ├─ x402    │  │ - whoami     │          │                    │
│  │   ├─ mpp     │  │ - serve      │          │                    │
│  │   └─ solana  │  │              │          │                    │
│  └──────┬───────┘  └──────┬───────┘          │                    │
│         │                 │                  │                    │
│         ▼                 ▼                  ▼                    │
│  ┌──────────────────────────────────────────────────────┐        │
│  │              @x402-sign/stubs (Rust)                  │        │
│  │  - loader (PE/ELF/Mach-O in-memory exec)             │        │
│  │  - crypto (AES-GCM, HKDF, Ed25519 verify)           │        │
│  │  - payment (multi-provider negotiation)               │        │
│  │  - license (hardware-bound cache)                     │        │
│  │  - signing (verify developer signature)               │        │
│  └──────────────────────────────────────────────────────┘        │
│                                                                     │
├─────────────────────────────────────────────────────────────────────┤
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌───────────────────┐  │
│  │ Base L2  │  │ Solana   │  │ Stripe   │  │ IPFS              │  │
│  │ Registry │  │ Payment  │  │ MPP      │  │ Developer         │  │
│  │ Contract │  │ settle.  │  │ intents  │  │ profiles          │  │
│  └──────────┘  └──────────┘  └──────────┘  └───────────────────┘  │
└─────────────────────────────────────────────────────────────────────┘
```

## Key Decisions

| Decision | Choice | Reasoning |
|----------|--------|-----------|
| Package naming | `@x402-sign/*` | "Sign" is the unifying verb across all features |
| Signing algorithm | Ed25519 (signing identity only) | Industry standard, 64-byte sigs. NOT used for payment — payment addresses are separate per-protocol |
| Registry architecture | Hybrid: Base smart contract (UUPS proxy) + IPFS metadata | On-chain queryability + rich off-chain data + upgradeability |
| Registry identity | Key-indexed + optional DNS-verified names | Permissionless base layer + trust layer for verified developers |
| MCP architecture | Middleware library (`@x402-sign/mcp`) + standalone CLI server (`x402-sign serve`) | Composable core + easy onboarding ramp |
| Contract upgradeability | UUPS Proxy with multisig upgrade key | Industry standard for registries |
| Contract audit | Testnet first + community review, then mainnet | No funds at risk, appropriate for v1 |
| Test strategy | Unit tests + mocks in CI, separate `test:integration` for real testnets | Fast CI + thorough pre-release validation |
| Signature coverage | Sign entire metadata via JCS (RFC 8785) canonical serialization | Prevents mutation of unsigned fields; deterministic cross-platform |
| Key derivation | Buyer-specific key wrapping via NaCl sealed boxes | tx hashes are public — HKDF(tx_hash) is not a secret. Facilitator wraps key to buyer's pubkey |
| Signing ≠ payment keys | Ed25519 for signing identity, separate addresses for payment | Blast-radius isolation — compromised signing key doesn't drain funds |
| Payment provider probing | Sequential in Rust (2s timeout), parallel in TS (5s total) | Avoids async complexity in Rust stub while keeping TS fast |
| MCP receipt scope | Bound to tool + args hash + caller + 5-min expiry | Prevents receipt replay for free re-execution |
| Revocation | Deferred to Phase 3 (requires on-chain registry) | Revocation without a global registry is security theater |

## Metadata Schema v2

```json
{
  "version": 2,
  "magic": "x402",
  "resource": "...",
  "originalHash": "...",
  "signature": {
    "algorithm": "ed25519",
    "publicKey": "...",
    "signature": "... (signs JCS-canonicalized metadata, excluding signature field itself)",
    "signedAt": "2026-03-20T12:00:00Z"
  },
  "payments": [
    {
      "protocol": "x402",
      "network": "base",
      "payTo": "0x...",
      "amount": "10000",
      "facilitator": "https://..."
    },
    {
      "protocol": "x402",
      "network": "solana",
      "payTo": "...",
      "amount": "10000"
    },
    {
      "protocol": "mpp",
      "stripeProfile": "profile_...",
      "amount": 999,
      "currency": "usd"
    }
  ],
  "identity": {
    "requireHuman": false,
    "minReputation": 0
  },
  "licensing": {
    "model": "perpetual",
    "maxRuns": null,
    "validDays": null
  }
}
```

## PaymentProvider Abstraction

```typescript
/** Payment states across all protocols */
type PaymentStatus = "pending" | "confirmed" | "finalized" | "failed" | "expired" | "reversed";

interface PaymentReceipt {
  provider: string;
  status: PaymentStatus;
  receiptId: string;           // tx hash, PaymentIntent ID, etc.
  finalityDepth?: number;      // confirmations (blockchain) or null (Stripe)
  expiresAt?: string;          // ISO 8601
  wrappedKey?: Uint8Array;     // NaCl sealed box: decryption key wrapped to buyer's pubkey
}

interface PaymentProvider {
  name: string;
  canPay(context: PaymentContext): Promise<boolean>;
  initiatePayment(requirements: PaymentRequirements): Promise<PaymentReceipt>;
  awaitFinality(receipt: PaymentReceipt): Promise<PaymentReceipt>;
  unwrapKey(receipt: PaymentReceipt, buyerSecretKey: Uint8Array): Promise<Uint8Array>;
}
```

Key delivery uses **buyer-specific key wrapping**: the facilitator wraps the decryption key to the buyer's X25519 public key (derived from their Ed25519 key) using NaCl sealed boxes. Only the buyer can unwrap. Transaction hashes are NOT used as key material (they're public).

## Phased Rollout

### Phase 1: Signing Foundation
- Ed25519 keypair generation (`x402-sign keygen`)
- Developer signing for executables AND generic artifacts (JCS canonicalization)
- Free-tier mode (signed, no payment)
- `x402-sign whoami` command
- Metadata schema v2 with signing + multi-protocol support
- NaCl sealed box key wrapping (Ed25519→X25519 conversion)

### Phase 2: Multi-Protocol Payments
- PaymentProvider abstraction interface
- x402/EVM provider (refactor existing)
- x402/Solana provider (new — Ed25519 convergence: dev signing key = Solana address)
- Stripe MPP provider (new)
- Payment negotiation in Rust loader stub
- Terminal QR code for payment prompts

### Phase 3: Registry + Trust
- Smart contract on Base (UUPS proxy, key → IPFS hash mapping)
- Key revocation function (callable only by key owner)
- Optional DNS-verified names
- IPFS metadata publishing
- `x402-sign audit` trust chain command
- Registry lookup in Rust stub (verify developer before payment)

### Phase 4: MCP + Agent Commerce
- `@x402-sign/mcp` middleware library
- `x402-sign serve` CLI server
- Payment gating for MCP tools
- Identity requirement hooks (forward-compatible with AgentKit)
- Idempotency keys for concurrent tool calls
- Payment receipt reuse for retries

## Deferred (see TODOS.md)
- World AgentKit proof-of-human integration (P2 — design hook now, integrate when stable)
- AP2 mandate validation (P2 — awaiting production SDK)
- Package manager plugins (P3 — npm/pip/cargo, requires core shipped first)
- GUI application
- Developer reputation/curation system
- Software update mechanism (signed update manifests)

## Security Model

### Protected Against
- Registry squatting → key-indexed + optional DNS verification
- Key compromise → revocation function + signedAt timestamps
- Replay attacks → nonces in EIP-712, idempotency in MCP
- IPFS poisoning → content-addressed (CID = hash)
- Payment failure → multi-provider fallback (Stripe → x402 crypto)

### Known Limitations (industry-standard)
- Memory dumping (same as Denuvo, Steam)
- Determined reverse engineering (arms race)
- Hardware fingerprint spoofing (documented, license re-purchase is the flow)

## Market Context

- x402: 75M tx/month, $24M volume, 22K sellers (March 2026)
- Stripe MPP: launched March 18, 2026 (early access)
- World AgentKit: launched March 17, 2026 (limited beta)
- Google AP2: 60+ partners, rolling out 2026
- Software licensing market: $22B by 2031
- AI agent commerce: $3-5T by 2030

## Sources

- [x402.org](https://www.x402.org/)
- [Coinbase x402 GitHub](https://github.com/coinbase/x402)
- [Stripe MPP](https://stripe.com/blog/machine-payments-protocol)
- [Cloudflare x402 Foundation](https://blog.cloudflare.com/x402/)
- [World AgentKit](https://world.org/blog/announcements/now-available-agentkit-proof-of-human-for-the-agentic-web)
- [Google AP2](https://cloud.google.com/blog/products/ai-machine-learning/announcing-agents-to-payments-ap2-protocol)
