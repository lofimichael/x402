/**
 * Crypto Module Unit Tests
 *
 * Tests for determinism, roundtrip encryption, key derivation,
 * and validation of cryptographic functions.
 */

import { describe, it, expect, beforeEach } from "vitest";
import {
  hash,
  hashHex,
  computeFileHash,
  deriveEncryptionKey,
  deriveCacheKey,
  deriveNonce,
  encrypt,
  decrypt,
  encryptPayload,
  decryptPayload,
  generateRandomBytes,
  generateRandomHex,
  generateResourceId,
  generateAuthorizationNonce,
  generateHardwareFingerprint,
  bytesToHex,
  hexToBytes,
  CRYPTO_CONSTANTS,
} from "../../src/crypto.js";
import type { ProtectionMetadata, PaymentRequirements, HexString } from "../../src/types.js";

// =============================================================================
// Test Fixtures
// =============================================================================

const TEST_DATA = new TextEncoder().encode("Hello, x402!");
const TEST_TX_HASH: HexString = "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
const TEST_FILE_HASH = "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890";
const TEST_FINGERPRINT = "machine-fingerprint-abc123";

function createTestMetadata(
  overrides: Partial<ProtectionMetadata> = {}
): Omit<ProtectionMetadata, "nonce" | "encryptedPayloadSize"> {
  const requirements: PaymentRequirements = {
    scheme: "exact",
    network: "base-sepolia",
    maxAmountRequired: "1000000",
    asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e" as HexString,
    payTo: "0x1234567890123456789012345678901234567890" as HexString,
    resource: "x402-test-resource-12345678",
    description: "Test file",
    maxTimeoutSeconds: 600,
  };

  return {
    version: 1,
    magic: new Uint8Array([0x78, 0x34, 0x30, 0x32]),
    requirements,
    facilitator: "https://x402.org/facilitator",
    originalHash: TEST_FILE_HASH,
    originalEntryPoint: 4096,
    encryptedPayloadOffset: 8192,
    format: "pe",
    createdAt: "2025-01-01T00:00:00Z",
    ...overrides,
  };
}

// =============================================================================
// Hashing Tests
// =============================================================================

describe("hash()", () => {
  it("produces deterministic output for same input", () => {
    const hash1 = hash(TEST_DATA);
    const hash2 = hash(TEST_DATA);

    expect(hash1).toEqual(hash2);
  });

  it("produces different output for different input", () => {
    const hash1 = hash(TEST_DATA);
    const hash2 = hash(new TextEncoder().encode("Different data"));

    expect(hash1).not.toEqual(hash2);
  });

  it("returns 32-byte (256-bit) hash", () => {
    const result = hash(TEST_DATA);
    expect(result.length).toBe(32);
  });

  it("handles empty input", () => {
    const result = hash(new Uint8Array(0));
    expect(result.length).toBe(32);
  });

  it("matches known SHA-256 test vector", () => {
    // SHA-256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    const emptyHash = hashHex(new Uint8Array(0));
    expect(emptyHash).toBe("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  });
});

describe("hashHex()", () => {
  it("returns 64-character hex string", () => {
    const result = hashHex(TEST_DATA);
    expect(result.length).toBe(64);
    expect(result).toMatch(/^[a-f0-9]{64}$/);
  });

  it("is deterministic", () => {
    const hex1 = hashHex(TEST_DATA);
    const hex2 = hashHex(TEST_DATA);
    expect(hex1).toBe(hex2);
  });
});

describe("computeFileHash()", () => {
  it("returns file hash as hex string", () => {
    const result = computeFileHash(TEST_DATA);
    expect(result.length).toBe(64);
    expect(result).toMatch(/^[a-f0-9]{64}$/);
  });

  it("is deterministic for same file", () => {
    const hash1 = computeFileHash(TEST_DATA);
    const hash2 = computeFileHash(TEST_DATA);
    expect(hash1).toBe(hash2);
  });
});

// =============================================================================
// Key Derivation Tests
// =============================================================================

describe("deriveEncryptionKey()", () => {
  it("produces deterministic key for same inputs", () => {
    const key1 = deriveEncryptionKey(TEST_TX_HASH, TEST_FILE_HASH);
    const key2 = deriveEncryptionKey(TEST_TX_HASH, TEST_FILE_HASH);

    expect(key1).toEqual(key2);
  });

  it("produces 32-byte key", () => {
    const key = deriveEncryptionKey(TEST_TX_HASH, TEST_FILE_HASH);
    expect(key.length).toBe(CRYPTO_CONSTANTS.KEY_SIZE);
  });

  it("produces different keys for different transaction hashes", () => {
    const key1 = deriveEncryptionKey(TEST_TX_HASH, TEST_FILE_HASH);
    const key2 = deriveEncryptionKey(
      "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff" as HexString,
      TEST_FILE_HASH
    );

    expect(key1).not.toEqual(key2);
  });

  it("produces different keys for different file hashes", () => {
    const key1 = deriveEncryptionKey(TEST_TX_HASH, TEST_FILE_HASH);
    const key2 = deriveEncryptionKey(
      TEST_TX_HASH,
      "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    );

    expect(key1).not.toEqual(key2);
  });

  it("handles transaction hash with 0x prefix", () => {
    const key = deriveEncryptionKey(TEST_TX_HASH, TEST_FILE_HASH);
    expect(key.length).toBe(32);
  });
});

describe("deriveCacheKey()", () => {
  it("produces deterministic key for same inputs", () => {
    const key1 = deriveCacheKey(TEST_FINGERPRINT, TEST_FILE_HASH);
    const key2 = deriveCacheKey(TEST_FINGERPRINT, TEST_FILE_HASH);

    expect(key1).toEqual(key2);
  });

  it("produces 32-byte key", () => {
    const key = deriveCacheKey(TEST_FINGERPRINT, TEST_FILE_HASH);
    expect(key.length).toBe(CRYPTO_CONSTANTS.KEY_SIZE);
  });

  it("produces different keys for different fingerprints (hardware binding)", () => {
    const key1 = deriveCacheKey(TEST_FINGERPRINT, TEST_FILE_HASH);
    const key2 = deriveCacheKey("different-machine-xyz789", TEST_FILE_HASH);

    expect(key1).not.toEqual(key2);
  });

  it("produces different keys for different file hashes", () => {
    const key1 = deriveCacheKey(TEST_FINGERPRINT, TEST_FILE_HASH);
    const key2 = deriveCacheKey(TEST_FINGERPRINT, "different-file-hash");

    expect(key1).not.toEqual(key2);
  });
});

describe("deriveNonce()", () => {
  it("produces deterministic nonce for same inputs", () => {
    const nonce1 = deriveNonce(TEST_FILE_HASH, "purpose-1");
    const nonce2 = deriveNonce(TEST_FILE_HASH, "purpose-1");

    expect(nonce1).toEqual(nonce2);
  });

  it("produces 12-byte nonce", () => {
    const nonce = deriveNonce(TEST_FILE_HASH, "test");
    expect(nonce.length).toBe(CRYPTO_CONSTANTS.NONCE_SIZE);
  });

  it("produces different nonces for different purposes (domain separation)", () => {
    const nonce1 = deriveNonce(TEST_FILE_HASH, "purpose-1");
    const nonce2 = deriveNonce(TEST_FILE_HASH, "purpose-2");

    expect(nonce1).not.toEqual(nonce2);
  });

  it("produces different nonces for different file hashes", () => {
    const nonce1 = deriveNonce(TEST_FILE_HASH, "test");
    const nonce2 = deriveNonce("different-hash", "test");

    expect(nonce1).not.toEqual(nonce2);
  });
});

// =============================================================================
// Encryption / Decryption Tests
// =============================================================================

describe("encrypt() / decrypt()", () => {
  let key: Uint8Array;
  let nonce: Uint8Array;

  beforeEach(() => {
    key = generateRandomBytes(32);
    nonce = generateRandomBytes(12);
  });

  it("roundtrip encryption/decryption returns original data", () => {
    const ciphertext = encrypt(TEST_DATA, key, nonce);
    const decrypted = decrypt(ciphertext, key, nonce);

    expect(decrypted).toEqual(TEST_DATA);
  });

  it("produces different ciphertext than plaintext", () => {
    const ciphertext = encrypt(TEST_DATA, key, nonce);
    expect(ciphertext).not.toEqual(TEST_DATA);
  });

  it("produces ciphertext longer than plaintext (includes tag)", () => {
    const ciphertext = encrypt(TEST_DATA, key, nonce);
    expect(ciphertext.length).toBe(TEST_DATA.length + CRYPTO_CONSTANTS.TAG_SIZE);
  });

  it("throws on invalid key size (too short)", () => {
    const shortKey = generateRandomBytes(16);
    expect(() => encrypt(TEST_DATA, shortKey, nonce)).toThrow(/Invalid key size/);
  });

  it("throws on invalid key size (too long)", () => {
    const longKey = generateRandomBytes(64);
    expect(() => encrypt(TEST_DATA, longKey, nonce)).toThrow(/Invalid key size/);
  });

  it("throws on invalid nonce size (too short)", () => {
    const shortNonce = generateRandomBytes(8);
    expect(() => encrypt(TEST_DATA, key, shortNonce)).toThrow(/Invalid nonce size/);
  });

  it("throws on invalid nonce size (too long)", () => {
    const longNonce = generateRandomBytes(16);
    expect(() => encrypt(TEST_DATA, key, longNonce)).toThrow(/Invalid nonce size/);
  });

  it("decryption fails with wrong key", () => {
    const ciphertext = encrypt(TEST_DATA, key, nonce);
    const wrongKey = generateRandomBytes(32);

    expect(() => decrypt(ciphertext, wrongKey, nonce)).toThrow();
  });

  it("decryption fails with wrong nonce", () => {
    const ciphertext = encrypt(TEST_DATA, key, nonce);
    const wrongNonce = generateRandomBytes(12);

    expect(() => decrypt(ciphertext, key, wrongNonce)).toThrow();
  });

  it("decryption fails with tampered ciphertext", () => {
    const ciphertext = encrypt(TEST_DATA, key, nonce);
    // Tamper with ciphertext
    ciphertext[0] ^= 0xff;

    expect(() => decrypt(ciphertext, key, nonce)).toThrow();
  });

  describe("with AAD", () => {
    const aad = new TextEncoder().encode("additional-data");

    it("roundtrip works with AAD", () => {
      const ciphertext = encrypt(TEST_DATA, key, nonce, aad);
      const decrypted = decrypt(ciphertext, key, nonce, aad);

      expect(decrypted).toEqual(TEST_DATA);
    });

    it("decryption fails with different AAD", () => {
      const ciphertext = encrypt(TEST_DATA, key, nonce, aad);
      const wrongAad = new TextEncoder().encode("wrong-data");

      expect(() => decrypt(ciphertext, key, nonce, wrongAad)).toThrow();
    });

    it("decryption fails with missing AAD", () => {
      const ciphertext = encrypt(TEST_DATA, key, nonce, aad);

      expect(() => decrypt(ciphertext, key, nonce)).toThrow();
    });

    it("decryption fails when AAD is added", () => {
      const ciphertext = encrypt(TEST_DATA, key, nonce);

      expect(() => decrypt(ciphertext, key, nonce, aad)).toThrow();
    });
  });
});

// =============================================================================
// Payload Encryption Tests
// =============================================================================

describe("encryptPayload() / decryptPayload()", () => {
  const testPayload = new TextEncoder().encode("This is a test executable payload!");
  let protectionKey: Uint8Array;
  let metadata: Omit<ProtectionMetadata, "nonce" | "encryptedPayloadSize">;

  beforeEach(() => {
    protectionKey = generateRandomBytes(32);
    metadata = createTestMetadata();
  });

  it("roundtrip encryption/decryption returns original payload", () => {
    const { encrypted, nonce } = encryptPayload(testPayload, protectionKey, metadata);

    const fullMetadata: ProtectionMetadata = {
      ...metadata,
      nonce,
      encryptedPayloadSize: encrypted.length,
    };

    const decrypted = decryptPayload(encrypted, protectionKey, fullMetadata);
    expect(decrypted).toEqual(testPayload);
  });

  it("returns valid hex nonce", () => {
    const { nonce } = encryptPayload(testPayload, protectionKey, metadata);

    expect(nonce.length).toBe(24); // 12 bytes = 24 hex chars
    expect(nonce).toMatch(/^[a-f0-9]{24}$/);
  });

  it("different encryptions produce different nonces (random)", () => {
    const result1 = encryptPayload(testPayload, protectionKey, metadata);
    const result2 = encryptPayload(testPayload, protectionKey, metadata);

    expect(result1.nonce).not.toBe(result2.nonce);
  });

  it("different encryptions produce different ciphertext (due to random nonce)", () => {
    const result1 = encryptPayload(testPayload, protectionKey, metadata);
    const result2 = encryptPayload(testPayload, protectionKey, metadata);

    expect(result1.encrypted).not.toEqual(result2.encrypted);
  });

  it("decryption fails with wrong metadata (AAD mismatch)", () => {
    const { encrypted, nonce } = encryptPayload(testPayload, protectionKey, metadata);

    const wrongMetadata: ProtectionMetadata = {
      ...metadata,
      nonce,
      encryptedPayloadSize: encrypted.length,
      originalHash: "wrong-hash-value",
    };

    expect(() => decryptPayload(encrypted, protectionKey, wrongMetadata)).toThrow();
  });

  it("decryption fails with wrong key", () => {
    const { encrypted, nonce } = encryptPayload(testPayload, protectionKey, metadata);

    const fullMetadata: ProtectionMetadata = {
      ...metadata,
      nonce,
      encryptedPayloadSize: encrypted.length,
    };

    const wrongKey = generateRandomBytes(32);
    expect(() => decryptPayload(encrypted, wrongKey, fullMetadata)).toThrow();
  });

  it("handles large payloads", () => {
    // Create a large payload by repeating a pattern (WebCrypto limits randomBytes to 64KB)
    const pattern = new TextEncoder().encode("PAYLOAD_DATA_".repeat(100));
    const largePayload = new Uint8Array(1024 * 100); // 100 KB
    for (let i = 0; i < largePayload.length; i++) {
      largePayload[i] = pattern[i % pattern.length];
    }

    const { encrypted, nonce } = encryptPayload(largePayload, protectionKey, metadata);

    const fullMetadata: ProtectionMetadata = {
      ...metadata,
      nonce,
      encryptedPayloadSize: encrypted.length,
    };

    const decrypted = decryptPayload(encrypted, protectionKey, fullMetadata);
    expect(decrypted).toEqual(largePayload);
  });
});

// =============================================================================
// Random Generation Tests
// =============================================================================

describe("generateRandomBytes()", () => {
  it("returns correct length", () => {
    expect(generateRandomBytes(16).length).toBe(16);
    expect(generateRandomBytes(32).length).toBe(32);
    expect(generateRandomBytes(64).length).toBe(64);
  });

  it("produces different values on each call (uniqueness)", () => {
    const bytes1 = generateRandomBytes(32);
    const bytes2 = generateRandomBytes(32);

    expect(bytes1).not.toEqual(bytes2);
  });

  it("handles zero length", () => {
    const result = generateRandomBytes(0);
    expect(result.length).toBe(0);
  });
});

describe("generateRandomHex()", () => {
  it("returns correct hex string length", () => {
    expect(generateRandomHex(16).length).toBe(32); // 16 bytes = 32 hex chars
    expect(generateRandomHex(32).length).toBe(64); // 32 bytes = 64 hex chars
  });

  it("returns valid hex characters", () => {
    const hex = generateRandomHex(32);
    expect(hex).toMatch(/^[a-f0-9]+$/);
  });

  it("produces different values on each call", () => {
    const hex1 = generateRandomHex(32);
    const hex2 = generateRandomHex(32);

    expect(hex1).not.toBe(hex2);
  });
});

describe("generateResourceId()", () => {
  it("returns string with x402- prefix", () => {
    const id = generateResourceId();
    expect(id.startsWith("x402-")).toBe(true);
  });

  it("returns correct format (x402- + 32 hex chars)", () => {
    const id = generateResourceId();
    expect(id).toMatch(/^x402-[a-f0-9]{32}$/);
  });

  it("produces unique IDs", () => {
    const id1 = generateResourceId();
    const id2 = generateResourceId();

    expect(id1).not.toBe(id2);
  });
});

describe("generateAuthorizationNonce()", () => {
  it("returns hex string with 0x prefix", () => {
    const nonce = generateAuthorizationNonce();
    expect(nonce.startsWith("0x")).toBe(true);
  });

  it("returns correct length (0x + 64 hex chars)", () => {
    const nonce = generateAuthorizationNonce();
    expect(nonce.length).toBe(66); // "0x" + 64 chars
  });

  it("returns valid hex characters", () => {
    const nonce = generateAuthorizationNonce();
    expect(nonce).toMatch(/^0x[a-f0-9]{64}$/);
  });

  it("produces unique nonces", () => {
    const nonce1 = generateAuthorizationNonce();
    const nonce2 = generateAuthorizationNonce();

    expect(nonce1).not.toBe(nonce2);
  });
});

// =============================================================================
// Hardware Fingerprinting Tests
// =============================================================================

describe("generateHardwareFingerprint()", () => {
  it("returns 64-character hex string", async () => {
    const fingerprint = await generateHardwareFingerprint();
    expect(fingerprint.length).toBe(64);
    expect(fingerprint).toMatch(/^[a-f0-9]{64}$/);
  });

  it("is deterministic on same machine", async () => {
    const fp1 = await generateHardwareFingerprint();
    const fp2 = await generateHardwareFingerprint();

    expect(fp1).toBe(fp2);
  });
});

// =============================================================================
// Utility Function Tests
// =============================================================================

describe("bytesToHex / hexToBytes", () => {
  it("bytesToHex converts correctly", () => {
    const bytes = new Uint8Array([0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]);
    expect(bytesToHex(bytes)).toBe("0123456789abcdef");
  });

  it("hexToBytes converts correctly", () => {
    const hex = "0123456789abcdef";
    const expected = new Uint8Array([0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]);
    expect(hexToBytes(hex)).toEqual(expected);
  });

  it("roundtrip works", () => {
    const original = generateRandomBytes(32);
    const hex = bytesToHex(original);
    const restored = hexToBytes(hex);

    expect(restored).toEqual(original);
  });

  it("handles empty input", () => {
    expect(bytesToHex(new Uint8Array(0))).toBe("");
    expect(hexToBytes("")).toEqual(new Uint8Array(0));
  });
});

// =============================================================================
// Constants Tests
// =============================================================================

describe("CRYPTO_CONSTANTS", () => {
  it("has correct key size", () => {
    expect(CRYPTO_CONSTANTS.KEY_SIZE).toBe(32);
  });

  it("has correct nonce size", () => {
    expect(CRYPTO_CONSTANTS.NONCE_SIZE).toBe(12);
  });

  it("has correct tag size", () => {
    expect(CRYPTO_CONSTANTS.TAG_SIZE).toBe(16);
  });

  it("has HKDF info string", () => {
    expect(CRYPTO_CONSTANTS.HKDF_INFO).toBe("x402-protect-v1");
  });
});
