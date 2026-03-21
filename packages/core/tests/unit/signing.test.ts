/**
 * Ed25519 Signing Tests
 *
 * Tests for keypair generation, metadata signing, verification,
 * and JCS canonicalization.
 */

import { describe, it, expect } from "vitest";
import {
  generateKeypair,
  getPublicKey,
  signMetadata,
  verifyMetadataSignature,
  jcsCanonicalize,
  prepareForSigning,
} from "../../src/signing.js";
import type { ProtectionMetadata } from "../../src/types.js";

// =============================================================================
// Test Fixtures
// =============================================================================

function createTestMetadata(): ProtectionMetadata {
  return {
    version: 2,
    magic: "x402",
    resource: "test-binary-v1.0.0",
    originalHash: "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
    originalEntryPoint: 4096,
    encryptedPayloadOffset: 8192,
    encryptedPayloadSize: 65536,
    nonce: "aabbccddeeff00112233",
    format: "pe",
    createdAt: "2025-01-01T00:00:00Z",
    payments: [{
      protocol: "x402" as const,
      network: "base" as const,
      payTo: "0x1234567890123456789012345678901234567890",
      amount: "9990000",
      facilitator: "https://x402.org/facilitator",
    }],
    licensing: { model: "perpetual" as const },
  };
}

// =============================================================================
// Keygen Tests
// =============================================================================

describe("generateKeypair()", () => {
  it("generates a valid keypair", () => {
    const keypair = generateKeypair();
    expect(keypair.privateKey).toHaveLength(64); // 32 bytes hex
    expect(keypair.publicKey).toHaveLength(64); // 32 bytes hex
    expect(keypair.privateKey).toMatch(/^[0-9a-f]+$/);
    expect(keypair.publicKey).toMatch(/^[0-9a-f]+$/);
  });

  it("generates unique keypairs", () => {
    const kp1 = generateKeypair();
    const kp2 = generateKeypair();
    expect(kp1.privateKey).not.toBe(kp2.privateKey);
    expect(kp1.publicKey).not.toBe(kp2.publicKey);
  });
});

describe("getPublicKey()", () => {
  it("derives the correct public key from private key", () => {
    const keypair = generateKeypair();
    const derivedPubKey = getPublicKey(keypair.privateKey);
    expect(derivedPubKey).toBe(keypair.publicKey);
  });
});

// =============================================================================
// JCS Canonicalization Tests
// =============================================================================

describe("jcsCanonicalize()", () => {
  it("sorts object keys", () => {
    expect(jcsCanonicalize({ b: 2, a: 1 })).toBe('{"a":1,"b":2}');
  });

  it("handles nested objects", () => {
    expect(jcsCanonicalize({ b: { d: 4, c: 3 }, a: 1 }))
      .toBe('{"a":1,"b":{"c":3,"d":4}}');
  });

  it("handles arrays", () => {
    expect(jcsCanonicalize([3, 1, 2])).toBe("[3,1,2]");
  });

  it("handles null", () => {
    expect(jcsCanonicalize(null)).toBe("null");
  });

  it("handles booleans", () => {
    expect(jcsCanonicalize(true)).toBe("true");
    expect(jcsCanonicalize(false)).toBe("false");
  });

  it("handles strings", () => {
    expect(jcsCanonicalize("hello")).toBe('"hello"');
  });

  it("handles numbers", () => {
    expect(jcsCanonicalize(42)).toBe("42");
    expect(jcsCanonicalize(3.14)).toBe("3.14");
  });

  it("omits undefined values", () => {
    expect(jcsCanonicalize({ a: 1, b: undefined, c: 3 }))
      .toBe('{"a":1,"c":3}');
  });
});

// =============================================================================
// Signing Tests
// =============================================================================

describe("signMetadata()", () => {
  it("produces a valid signature", () => {
    const keypair = generateKeypair();
    const metadata = createTestMetadata();

    const signature = signMetadata(metadata, keypair.privateKey);

    expect(signature.algorithm).toBe("ed25519");
    expect(signature.publicKey).toBe(keypair.publicKey);
    expect(signature.signature).toHaveLength(128); // 64 bytes hex
    expect(signature.signedAt).toBeTruthy();
  });

  it("produces deterministic signatures for same key+metadata", () => {
    const keypair = generateKeypair();
    const metadata = createTestMetadata();

    const sig1 = signMetadata(metadata, keypair.privateKey);
    const sig2 = signMetadata(metadata, keypair.privateKey);

    // Signatures should be the same (same message, same key, ed25519 is deterministic)
    expect(sig1.signature).toBe(sig2.signature);
  });
});

describe("verifyMetadataSignature()", () => {
  it("verifies a valid signature", () => {
    const keypair = generateKeypair();
    const metadata = createTestMetadata();
    metadata.signature = signMetadata(metadata, keypair.privateKey);

    expect(verifyMetadataSignature(metadata)).toBe(true);
  });

  it("rejects a tampered metadata", () => {
    const keypair = generateKeypair();
    const metadata = createTestMetadata();
    metadata.signature = signMetadata(metadata, keypair.privateKey);

    // Tamper with the resource
    metadata.resource = "tampered-resource";

    expect(verifyMetadataSignature(metadata)).toBe(false);
  });

  it("rejects a wrong public key", () => {
    const keypair1 = generateKeypair();
    const keypair2 = generateKeypair();
    const metadata = createTestMetadata();
    metadata.signature = signMetadata(metadata, keypair1.privateKey);

    // Replace public key with wrong one
    metadata.signature.publicKey = keypair2.publicKey;

    expect(verifyMetadataSignature(metadata)).toBe(false);
  });

  it("returns false for unsigned metadata", () => {
    const metadata = createTestMetadata();
    expect(verifyMetadataSignature(metadata)).toBe(false);
  });

  it("rejects a forged signature", () => {
    const keypair = generateKeypair();
    const metadata = createTestMetadata();
    metadata.signature = signMetadata(metadata, keypair.privateKey);

    // Forge signature
    metadata.signature.signature = "00".repeat(64);

    expect(verifyMetadataSignature(metadata)).toBe(false);
  });
});

describe("prepareForSigning()", () => {
  it("excludes signature field from signing payload", () => {
    const keypair = generateKeypair();
    const metadata = createTestMetadata();

    // Get bytes without signature
    const bytes1 = prepareForSigning(metadata);

    // Add a signature and get bytes again
    metadata.signature = signMetadata(metadata, keypair.privateKey);
    const bytes2 = prepareForSigning(metadata);

    // Should be identical — signature is excluded
    expect(bytes1).toEqual(bytes2);
  });

  it("produces deterministic output", () => {
    const metadata = createTestMetadata();
    const bytes1 = prepareForSigning(metadata);
    const bytes2 = prepareForSigning(metadata);
    expect(bytes1).toEqual(bytes2);
  });
});
