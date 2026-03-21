# x402-sign — Universal Signing + Payment Platform for the Agentic Web

> CEO Plan Review: 2026-03-20 | Mode: SCOPE EXPANSION | Status: CLEAR
> Eng Review: 2026-03-21 | verify subcommands, CI keygen flow, minItems:0, file permissions | TS signs, Rust verifies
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
│  │ - providers/ │  │   ├ license  │          │                    │
│  │   ├─ x402    │  │   └ signature│          │                    │
│  │   ├─ mpp     │  │ - audit      │          │                    │
│  │   └─ solana  │  │ - whoami     │          │                    │
│  │              │  │ - serve      │          │                    │
│  └──────┬───────┘  └──────┬───────┘          │                    │
│         │                 │                  │                    │
│         ▼                 ▼                  ▼                    │
│  ┌──────────────────────────────────────────────────────┐        │
│  │              @x402-sign/stubs (Rust)                  │        │
│  │  - loader (PE/ELF/Mach-O in-memory exec)             │        │
│  │  - crypto (AES-GCM, HKDF, Ed25519 verify)           │        │
│  │  - payment (multi-provider negotiation)               │        │
│  │  - license (hardware-bound cache)                     │        │
│  │  - signing (verify only — Rust stubs do NOT sign)     │        │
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
| Contract audit | Testnet first + community review, then formal audit before mainnet | **HIGH RISK** — controls identity and revocation for the entire platform. Require formal audit before mainnet. Multisig must be N-of-M with N >= 3. Evaluate immutable-with-migration vs UUPS at implementation time. |
| Test strategy | Unit tests + mocks in CI, separate `test:integration` for real testnets | Fast CI + thorough pre-release validation |
| Signature coverage | Sign entire metadata via JCS (RFC 8785) canonical serialization | Prevents mutation of unsigned fields; deterministic cross-platform |
| Key delivery | Dual-mode: NaCl sealed boxes (crypto buyers) + HTTPS ephemeral tokens (fiat/Stripe buyers) | tx hashes are public — HKDF(tx_hash) is not a secret. Crypto buyers: facilitator wraps key to buyer's X25519 pubkey. Fiat buyers: key delivered over TLS to authenticated session, cached locally. |
| Signing ≠ payment keys | Ed25519 for signing identity ONLY. Solana payment uses a separate keypair derived from a different seed. | Blast-radius isolation — compromised signing key doesn't drain funds. Signing keys and payment keys are NEVER the same keypair, even when both use Ed25519. |
| Payment provider probing | Two-phase: fast local `canPay()` (no network, no timeout) to filter, then sequential `initiatePayment()` on eligible providers (2s timeout each in Rust, parallel 5s total in TS) | Avoids 2s×N worst-case latency. `canPay()` is local (check wallet presence), only network calls get timeouts. |
| Payment finality | Protocol-specific "sufficient finality" | x402/Base: after facilitator confirms settlement. Stripe: after PaymentIntent succeeds. Chargebacks are seller's risk (standard digital goods). Chains: after provider-defined confirmation depth. |
| MCP receipt scope | Bound to tool + args hash + caller + 5-min expiry | Prevents receipt replay for free re-execution |
| Verify subcommands | `verify license` (payment check) + `verify signature` (Ed25519 check) | Separation of concerns — signature validity and payment status are independent questions |
| Key file permissions | File permissions `0600` + atomic writes for key files | Prevents accidental key exposure; atomic writes prevent corruption on crash |
| Shared binary parser | `readAndParseBinary()` utility shared across commands | Single codepath for reading x402-sign metadata from any binary format |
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
    "_note": "Reserved for Phase 3+. Loaders MUST ignore these fields until identity verification is implemented. Setting requireHuman: true has no effect until AgentKit integration ships.",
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

**`payments.minItems: 0` behavioral change:** When the payments array is empty, the artifact is free (signed, no payment required). All codepaths that assume a payment entry exists must handle the empty case:
- **Loader stub:** Must skip the entire payment flow when `payments` is empty — proceed directly to execution after signature verification.
- **CLI inspect:** Shows "Free (signed, no payment required)" when payments array is empty.
- **Payment negotiation:** `canPay()` / `initiatePayment()` loops must not panic or error on zero-length arrays.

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
  wrappedKey?: Uint8Array;     // NaCl sealed box: decryption key wrapped to buyer's pubkey (crypto buyers)
  ephemeralToken?: string;     // HTTPS-delivered key token (fiat/Stripe buyers)
  finalityLevel?: string;     // Provider-declared confidence: "settled", "confirmed", "pending"
  keyReceipt?: string;        // Facilitator-signed proof of key delivery (for dispute resolution)
}

interface PaymentProvider {
  name: string;
  canPay(context: PaymentContext): Promise<boolean>;       // Local check only — no network, no timeout
  initiatePayment(requirements: PaymentRequirements): Promise<PaymentReceipt>;
  awaitFinality(receipt: PaymentReceipt): Promise<PaymentReceipt>;
  unwrapKey(receipt: PaymentReceipt, buyerSecretKey: Uint8Array): Promise<Uint8Array>;
}
```

Key delivery uses **dual-mode buyer-specific wrapping**:
- **Crypto buyers** (who have Ed25519 keys): facilitator wraps decryption key to buyer's X25519 public key (derived from Ed25519) using NaCl sealed boxes. Only the buyer can unwrap.
- **Fiat/Stripe buyers** (no keypair): decryption key delivered as an ephemeral token over TLS to the authenticated payment session. Cached locally like a standard license.

Transaction hashes are NOT used as key material (they're public).

## Phased Rollout

### Phase 1: Signing Foundation
- Ed25519 keypair generation (`x402-sign keygen`)
- Developer signing for executables AND generic artifacts (JCS canonicalization)
- Verification split: `x402-sign verify license` (payment check) and `x402-sign verify signature` (Ed25519 check)
- Free-tier mode (signed, no payment)
- `x402-sign whoami` command
- Metadata schema v2 with signing + multi-protocol support
- NaCl sealed box key wrapping (Ed25519→X25519 conversion)
- **Cross-language scope: TS signs, Rust verifies.** Rust stubs only verify signatures — they do not sign.

#### CI Signing Flow (GitHub Actions)

Two-phase setup:

**Phase 1 — One-time manual setup:**
1. Developer runs `x402-sign keygen --ci` locally
2. Command prints private key to stderr with `::add-mask::` GitHub Actions annotation (auto-masked in CI logs). **Note:** `::add-mask::` only works inside GitHub Actions runners. When run locally, the key is printed in cleartext — treat terminal output with the same care as any private key.
3. Developer copies private key to repo secrets as `X402_SIGN_PRIVATE_KEY`
4. Developer commits public key to `.x402-sign/keys.json` in the repo

**Phase 2 — Automated release signing:**
1. Release workflow reads `X402_SIGN_PRIVATE_KEY` from secrets
2. Signs build artifacts during release
3. Uploads signed artifacts

### Phase 2: Multi-Protocol Payments
- PaymentProvider abstraction interface
- x402/EVM provider (refactor existing)
- x402/Solana provider (new — separate Solana keypair, NOT the signing key)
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
- Replay attacks → nonces in EIP-712, idempotency in MCP
- IPFS poisoning → content-addressed (CID = hash)
- Payment failure → multi-provider fallback (Stripe → x402 crypto)
- Facilitator failure → retry with exponential backoff + signed key receipts for dispute resolution

### Known Limitations (industry-standard)
- Memory dumping (same as Denuvo, Steam)
- Determined reverse engineering (arms race)
- Hardware fingerprint spoofing (documented, license re-purchase is the flow)
- **Key compromise has no remediation until Phase 3 registry ships.** Developers should treat signing keys with the same care as SSH keys. `signedAt` provides forensic timeline but no active protection without a revocation list. Revocation is deferred to Phase 3 (requires on-chain registry) — revocation without a global registry is security theater.

### Facilitator Trust Model

The facilitator is a trust dependency for key delivery. Mitigations:
- **Retry with exponential backoff**: if facilitator is unreachable after payment, retry up to 5 times with backoff
- **Signed key receipts**: facilitator signs a receipt proving key was (or wasn't) delivered. Buyer can use receipt to re-request key delivery or prove non-delivery for dispute resolution.
- **Proof of payment**: on-chain transactions serve as independent proof of payment. If facilitator withholds key after settlement, buyer has on-chain evidence.

### Error Handling Requirements

**NaCl sealed box key mismatch (critical):** When a buyer attempts to decrypt with a different Ed25519 key than the one used at purchase, the NaCl sealed box `open` operation fails (it is authenticated). Implementations MUST:
1. Catch the NaCl unsealing error before attempting AES-GCM decryption
2. Surface a clear error: "Key mismatch — your identity key doesn't match the one used at purchase time. Re-purchase with your current key or restore your original key."
3. Never pass NaCl failure output to AES-GCM (garbage-in produces opaque errors)

**Facilitator unreachable after payment:** If payment settles on-chain but the facilitator fails to deliver the wrapped key, the buyer has proof of payment (on-chain tx) but no key. Implementations MUST:
1. Retry key delivery with exponential backoff (max 5 attempts)
2. If all retries fail, display the transaction hash and instruct the buyer to contact the developer or re-request via the facilitator's key receipt endpoint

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
