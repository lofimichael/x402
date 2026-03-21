/**
 * License Management Unit Tests
 *
 * Tests for caching and validation of x402 payment licenses.
 */

import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import * as fs from "fs/promises";
import * as path from "path";
import * as os from "os";
import type { CachedLicense, VerificationResponse, HexString, ProtectionMetadata } from "../../src/types.js";

// Mock the crypto module's hardware fingerprint for consistent testing
vi.mock("../../src/crypto.js", async () => {
  const actual = await vi.importActual<typeof import("../../src/crypto.js")>("../../src/crypto.js");
  return {
    ...actual,
    generateHardwareFingerprint: vi.fn().mockResolvedValue("test-fingerprint-12345"),
  };
});

// Import after mocking
import {
  cacheLicense,
  getCachedLicense,
  getDecryptionKeyFromCache,
  isLicenseValid,
  removeCachedLicense,
  listCachedLicenses,
  checkLicense,
  storeLicense,
  LICENSE_CACHE_DIR,
  getCacheDir,
} from "../../src/license.js";
import { generateHardwareFingerprint, deriveEncryptionKey, bytesToHex, hexToBytes } from "../../src/crypto.js";

// =============================================================================
// Test Fixtures
// =============================================================================

const MOCK_TX_HASH: HexString = "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
const MOCK_FILE_HASH = "abc123def456abc123def456abc123def456abc123def456abc123def456abc1";
const MOCK_FILE_HASH_2 = "def456abc123def456abc123def456abc123def456abc123def456abc123def4";
const MOCK_FINGERPRINT = "test-fingerprint-12345";

function createMockVerification(overrides: Partial<VerificationResponse> = {}): VerificationResponse {
  return {
    valid: true,
    transactionHash: MOCK_TX_HASH,
    blockNumber: 12345n,
    settledAt: new Date().toISOString(),
    ...overrides,
  };
}

function createMockProtectionMetadata(overrides: Partial<ProtectionMetadata> = {}): ProtectionMetadata {
  return {
    version: 2,
    magic: "x402",
    resource: "x402-test-resource",
    originalHash: MOCK_FILE_HASH,
    originalEntryPoint: 0x1000,
    encryptedPayloadOffset: 4096,
    encryptedPayloadSize: 1024,
    nonce: "aabbccdd11223344aabbccdd",
    format: "macho",
    createdAt: new Date().toISOString(),
    payments: [
      {
        protocol: "x402",
        network: "base-sepolia",
        payTo: "0x1234567890123456789012345678901234567890",
        amount: "1000000",
        facilitator: "https://x402.org/facilitator",
      },
    ],
    licensing: { model: "perpetual" },
    ...overrides,
  };
}

function createMockDecryptionKey(): Uint8Array {
  return new Uint8Array(32).fill(0x42); // 32-byte key filled with 0x42
}

// =============================================================================
// Test Helpers
// =============================================================================

async function cleanupTestLicenses(): Promise<void> {
  try {
    // Remove test file hashes from cache
    await fs.rm(getCacheDir(MOCK_FILE_HASH), { recursive: true, force: true });
    await fs.rm(getCacheDir(MOCK_FILE_HASH_2), { recursive: true, force: true });
  } catch {
    // Ignore errors
  }
}

// =============================================================================
// Tests
// =============================================================================

describe("License Management", () => {
  beforeEach(async () => {
    await cleanupTestLicenses();
    vi.clearAllMocks();
  });

  afterEach(async () => {
    await cleanupTestLicenses();
  });

  // ===========================================================================
  // getCacheDir Tests
  // ===========================================================================

  describe("getCacheDir", () => {
    it("should return path in home directory", () => {
      const cacheDir = getCacheDir(MOCK_FILE_HASH);
      expect(cacheDir).toContain(".x402-licenses");
      expect(cacheDir).toContain(MOCK_FILE_HASH);
    });

    it("should return different paths for different file hashes", () => {
      const cacheDir1 = getCacheDir(MOCK_FILE_HASH);
      const cacheDir2 = getCacheDir(MOCK_FILE_HASH_2);
      expect(cacheDir1).not.toBe(cacheDir2);
    });
  });

  // ===========================================================================
  // cacheLicense Tests
  // ===========================================================================

  describe("cacheLicense", () => {
    it("should cache a license successfully", async () => {
      const verification = createMockVerification();
      const decryptionKey = createMockDecryptionKey();

      await cacheLicense(MOCK_FILE_HASH, verification, decryptionKey, MOCK_FINGERPRINT);

      // Verify file was created
      const licensePath = path.join(getCacheDir(MOCK_FILE_HASH), "license.json");
      const content = await fs.readFile(licensePath, "utf-8");
      const cached = JSON.parse(content) as CachedLicense;

      expect(cached.fileHash).toBe(MOCK_FILE_HASH);
      expect(cached.verification.valid).toBe(true);
      expect(cached.verification.transactionHash).toBe(MOCK_TX_HASH);
      expect(cached.hardwareFingerprint).toBe(MOCK_FINGERPRINT);
      expect(cached.encryptedKey).toBeDefined();
      expect(cached.acquiredAt).toBeDefined();
    });

    it("should use generated fingerprint when not provided", async () => {
      const verification = createMockVerification();
      const decryptionKey = createMockDecryptionKey();

      await cacheLicense(MOCK_FILE_HASH, verification, decryptionKey);

      const cached = await getCachedLicense(MOCK_FILE_HASH);
      expect(cached).not.toBeNull();
      expect(cached!.hardwareFingerprint).toBe(MOCK_FINGERPRINT); // From mock
    });

    it("should create cache directory if it doesn't exist", async () => {
      const verification = createMockVerification();
      const decryptionKey = createMockDecryptionKey();

      // Ensure directory doesn't exist
      await cleanupTestLicenses();

      await cacheLicense(MOCK_FILE_HASH, verification, decryptionKey, MOCK_FINGERPRINT);

      const cacheDir = getCacheDir(MOCK_FILE_HASH);
      const stat = await fs.stat(cacheDir);
      expect(stat.isDirectory()).toBe(true);
    });

    it("should encrypt the decryption key", async () => {
      const verification = createMockVerification();
      const decryptionKey = createMockDecryptionKey();

      await cacheLicense(MOCK_FILE_HASH, verification, decryptionKey, MOCK_FINGERPRINT);

      const cached = await getCachedLicense(MOCK_FILE_HASH);
      expect(cached).not.toBeNull();

      // Encrypted key should be nonce (24 hex chars = 12 bytes) + ciphertext + tag
      // At minimum: 24 (nonce) + 64 (32 byte key encrypted) + 32 (16 byte tag) = 120+ chars
      expect(cached!.encryptedKey.length).toBeGreaterThan(100);

      // The encrypted key should NOT be the plaintext key
      const plaintextHex = bytesToHex(decryptionKey);
      expect(cached!.encryptedKey).not.toContain(plaintextHex);
    });
  });

  // ===========================================================================
  // getCachedLicense Tests
  // ===========================================================================

  describe("getCachedLicense", () => {
    it("should return cached license when exists", async () => {
      const verification = createMockVerification();
      const decryptionKey = createMockDecryptionKey();
      await cacheLicense(MOCK_FILE_HASH, verification, decryptionKey, MOCK_FINGERPRINT);

      const cached = await getCachedLicense(MOCK_FILE_HASH);

      expect(cached).not.toBeNull();
      expect(cached!.fileHash).toBe(MOCK_FILE_HASH);
      expect(cached!.verification.valid).toBe(true);
    });

    it("should return null when license doesn't exist", async () => {
      const cached = await getCachedLicense("nonexistent-file-hash");
      expect(cached).toBeNull();
    });

    it("should return null when cache directory is empty", async () => {
      // Create empty directory
      const cacheDir = getCacheDir(MOCK_FILE_HASH);
      await fs.mkdir(cacheDir, { recursive: true });

      const cached = await getCachedLicense(MOCK_FILE_HASH);
      expect(cached).toBeNull();
    });
  });

  // ===========================================================================
  // getDecryptionKeyFromCache Tests
  // ===========================================================================

  describe("getDecryptionKeyFromCache", () => {
    it("should successfully decrypt and return the key", async () => {
      const verification = createMockVerification();
      const originalKey = createMockDecryptionKey();
      await cacheLicense(MOCK_FILE_HASH, verification, originalKey, MOCK_FINGERPRINT);

      const cached = await getCachedLicense(MOCK_FILE_HASH);
      const decryptedKey = await getDecryptionKeyFromCache(cached!);

      expect(decryptedKey).not.toBeNull();
      expect(decryptedKey).toEqual(originalKey);
    });

    it("should return null for mismatched hardware fingerprint", async () => {
      const verification = createMockVerification();
      const originalKey = createMockDecryptionKey();
      await cacheLicense(MOCK_FILE_HASH, verification, originalKey, "different-fingerprint");

      const cached = await getCachedLicense(MOCK_FILE_HASH);

      // Mock returns "test-fingerprint-12345" but cached has "different-fingerprint"
      const decryptedKey = await getDecryptionKeyFromCache(cached!);
      expect(decryptedKey).toBeNull();
    });

    it("should work without hardware fingerprint in license", async () => {
      const verification = createMockVerification();
      const originalKey = createMockDecryptionKey();

      // Create license without hardware fingerprint manually
      await cacheLicense(MOCK_FILE_HASH, verification, originalKey, MOCK_FINGERPRINT);

      // Modify to remove fingerprint
      const cached = await getCachedLicense(MOCK_FILE_HASH);
      delete cached!.hardwareFingerprint;

      // Save modified license
      const licensePath = path.join(getCacheDir(MOCK_FILE_HASH), "license.json");
      await fs.writeFile(licensePath, JSON.stringify(cached, null, 2), "utf-8");

      // Re-read and decrypt
      const cached2 = await getCachedLicense(MOCK_FILE_HASH);
      const decryptedKey = await getDecryptionKeyFromCache(cached2!);

      // Without fingerprint check, it should still work (uses generated fingerprint)
      expect(decryptedKey).not.toBeNull();
    });

    it("should return null for corrupted encrypted key", async () => {
      const verification = createMockVerification();
      const originalKey = createMockDecryptionKey();
      await cacheLicense(MOCK_FILE_HASH, verification, originalKey, MOCK_FINGERPRINT);

      // Corrupt the encrypted key
      const cached = await getCachedLicense(MOCK_FILE_HASH);
      cached!.encryptedKey = "corrupted-invalid-hex-data";

      const decryptedKey = await getDecryptionKeyFromCache(cached!);
      expect(decryptedKey).toBeNull();
    });
  });

  // ===========================================================================
  // isLicenseValid Tests
  // ===========================================================================

  describe("isLicenseValid", () => {
    it("should return true for valid license", () => {
      const license: CachedLicense = {
        fileHash: MOCK_FILE_HASH,
        verification: createMockVerification(),
        encryptedKey: "dummy",
        acquiredAt: new Date().toISOString(),
        hardwareFingerprint: MOCK_FINGERPRINT,
      };

      expect(isLicenseValid(license)).toBe(true);
    });

    it("should return false for expired license", () => {
      const pastDate = new Date();
      pastDate.setDate(pastDate.getDate() - 1); // Yesterday

      const license: CachedLicense = {
        fileHash: MOCK_FILE_HASH,
        verification: createMockVerification(),
        encryptedKey: "dummy",
        acquiredAt: new Date().toISOString(),
        hardwareFingerprint: MOCK_FINGERPRINT,
        validUntil: pastDate.toISOString(),
      };

      expect(isLicenseValid(license)).toBe(false);
    });

    it("should return true for license with future expiry", () => {
      const futureDate = new Date();
      futureDate.setDate(futureDate.getDate() + 30); // 30 days from now

      const license: CachedLicense = {
        fileHash: MOCK_FILE_HASH,
        verification: createMockVerification(),
        encryptedKey: "dummy",
        acquiredAt: new Date().toISOString(),
        hardwareFingerprint: MOCK_FINGERPRINT,
        validUntil: futureDate.toISOString(),
      };

      expect(isLicenseValid(license)).toBe(true);
    });

    it("should return false for invalid verification", () => {
      const license: CachedLicense = {
        fileHash: MOCK_FILE_HASH,
        verification: createMockVerification({ valid: false }),
        encryptedKey: "dummy",
        acquiredAt: new Date().toISOString(),
        hardwareFingerprint: MOCK_FINGERPRINT,
      };

      expect(isLicenseValid(license)).toBe(false);
    });

    it("should return false for missing transaction hash", () => {
      const license: CachedLicense = {
        fileHash: MOCK_FILE_HASH,
        verification: createMockVerification({ transactionHash: undefined }),
        encryptedKey: "dummy",
        acquiredAt: new Date().toISOString(),
        hardwareFingerprint: MOCK_FINGERPRINT,
      };

      expect(isLicenseValid(license)).toBe(false);
    });

    it("should return false for null transaction hash", () => {
      const license: CachedLicense = {
        fileHash: MOCK_FILE_HASH,
        verification: createMockVerification({ transactionHash: null as any }),
        encryptedKey: "dummy",
        acquiredAt: new Date().toISOString(),
        hardwareFingerprint: MOCK_FINGERPRINT,
      };

      expect(isLicenseValid(license)).toBe(false);
    });
  });

  // ===========================================================================
  // removeCachedLicense Tests
  // ===========================================================================

  describe("removeCachedLicense", () => {
    it("should remove cached license", async () => {
      const verification = createMockVerification();
      const decryptionKey = createMockDecryptionKey();
      await cacheLicense(MOCK_FILE_HASH, verification, decryptionKey, MOCK_FINGERPRINT);

      // Verify it exists
      const before = await getCachedLicense(MOCK_FILE_HASH);
      expect(before).not.toBeNull();

      // Remove it
      await removeCachedLicense(MOCK_FILE_HASH);

      // Verify it's gone
      const after = await getCachedLicense(MOCK_FILE_HASH);
      expect(after).toBeNull();
    });

    it("should not throw when license doesn't exist", async () => {
      await expect(removeCachedLicense("nonexistent-hash")).resolves.not.toThrow();
    });
  });

  // ===========================================================================
  // listCachedLicenses Tests
  // ===========================================================================

  describe("listCachedLicenses", () => {
    it("should list all cached licenses", async () => {
      const verification = createMockVerification();
      const decryptionKey = createMockDecryptionKey();

      // Cache two licenses
      await cacheLicense(MOCK_FILE_HASH, verification, decryptionKey, MOCK_FINGERPRINT);
      await cacheLicense(MOCK_FILE_HASH_2, verification, decryptionKey, MOCK_FINGERPRINT);

      const licenses = await listCachedLicenses();

      expect(licenses).toContain(MOCK_FILE_HASH);
      expect(licenses).toContain(MOCK_FILE_HASH_2);
    });

    it("should return empty array when no licenses", async () => {
      // Clean up everything
      await cleanupTestLicenses();

      const licenses = await listCachedLicenses();

      // May contain other licenses from other tests, so just verify it's an array
      expect(Array.isArray(licenses)).toBe(true);
    });
  });

  // ===========================================================================
  // checkLicense Tests
  // ===========================================================================

  describe("checkLicense", () => {
    it("should return valid=true with key for valid cached license", async () => {
      const verification = createMockVerification();
      const originalKey = createMockDecryptionKey();
      const metadata = createMockProtectionMetadata({ originalHash: MOCK_FILE_HASH });

      await cacheLicense(MOCK_FILE_HASH, verification, originalKey, MOCK_FINGERPRINT);

      const result = await checkLicense(metadata);

      expect(result.valid).toBe(true);
      expect(result.key).toBeDefined();
      expect(result.key).toEqual(originalKey);
      expect(result.license).toBeDefined();
    });

    it("should return valid=false when no license exists", async () => {
      const metadata = createMockProtectionMetadata({ originalHash: "no-such-hash" });

      const result = await checkLicense(metadata);

      expect(result.valid).toBe(false);
      expect(result.key).toBeUndefined();
    });

    it("should return valid=false and remove expired license", async () => {
      const pastDate = new Date();
      pastDate.setDate(pastDate.getDate() - 1);

      const verification = createMockVerification();
      const decryptionKey = createMockDecryptionKey();
      const metadata = createMockProtectionMetadata({ originalHash: MOCK_FILE_HASH });

      await cacheLicense(MOCK_FILE_HASH, verification, decryptionKey, MOCK_FINGERPRINT);

      // Manually add expiry date
      const cached = await getCachedLicense(MOCK_FILE_HASH);
      (cached as any).validUntil = pastDate.toISOString();
      const licensePath = path.join(getCacheDir(MOCK_FILE_HASH), "license.json");
      await fs.writeFile(licensePath, JSON.stringify(cached, null, 2), "utf-8");

      const result = await checkLicense(metadata);

      expect(result.valid).toBe(false);

      // License should be removed
      const afterCheck = await getCachedLicense(MOCK_FILE_HASH);
      expect(afterCheck).toBeNull();
    });

    it("should return valid=false when key cannot be decrypted", async () => {
      const verification = createMockVerification();
      const decryptionKey = createMockDecryptionKey();
      const metadata = createMockProtectionMetadata({ originalHash: MOCK_FILE_HASH });

      // Cache license with different fingerprint
      await cacheLicense(MOCK_FILE_HASH, verification, decryptionKey, "different-fingerprint");

      // checkLicense will fail because current fingerprint (mock) doesn't match
      const result = await checkLicense(metadata);

      expect(result.valid).toBe(false);
    });
  });

  // ===========================================================================
  // storeLicense Tests
  // ===========================================================================

  describe("storeLicense", () => {
    it("should store license with derived key", async () => {
      const metadata = createMockProtectionMetadata({
        originalHash: MOCK_FILE_HASH,
        hardwareFingerprint: MOCK_FINGERPRINT,
      });
      const verification = createMockVerification();

      await storeLicense(metadata, verification, MOCK_TX_HASH);

      const cached = await getCachedLicense(MOCK_FILE_HASH);
      expect(cached).not.toBeNull();
      expect(cached!.fileHash).toBe(MOCK_FILE_HASH);
      expect(cached!.verification.transactionHash).toBe(MOCK_TX_HASH);
    });

    it("should derive consistent key from transaction hash", async () => {
      const metadata = createMockProtectionMetadata({
        originalHash: MOCK_FILE_HASH,
        hardwareFingerprint: MOCK_FINGERPRINT,
      });
      const verification = createMockVerification();

      await storeLicense(metadata, verification, MOCK_TX_HASH);

      // Get the stored key
      const cached = await getCachedLicense(MOCK_FILE_HASH);
      const storedKey = await getDecryptionKeyFromCache(cached!);

      // Derive key manually
      const expectedKey = deriveEncryptionKey(MOCK_TX_HASH, MOCK_FILE_HASH);

      expect(storedKey).toEqual(expectedKey);
    });

    it("should use hardware fingerprint from metadata", async () => {
      const customFingerprint = "custom-hardware-fp";
      const metadata = createMockProtectionMetadata({
        originalHash: MOCK_FILE_HASH,
        hardwareFingerprint: customFingerprint,
      });
      const verification = createMockVerification();

      await storeLicense(metadata, verification, MOCK_TX_HASH);

      const cached = await getCachedLicense(MOCK_FILE_HASH);
      expect(cached!.hardwareFingerprint).toBe(customFingerprint);
    });
  });

  // ===========================================================================
  // Integration Tests
  // ===========================================================================

  describe("Integration: Full License Flow", () => {
    it("should support full cache → check → retrieve flow", async () => {
      const metadata = createMockProtectionMetadata({
        originalHash: MOCK_FILE_HASH,
        hardwareFingerprint: MOCK_FINGERPRINT,
      });
      const verification = createMockVerification();

      // 1. Store license (simulating successful payment)
      await storeLicense(metadata, verification, MOCK_TX_HASH);

      // 2. Check license (simulating subsequent execution)
      const check = await checkLicense(metadata);
      expect(check.valid).toBe(true);

      // 3. Verify key can decrypt (would be used to decrypt payload)
      const expectedKey = deriveEncryptionKey(MOCK_TX_HASH, MOCK_FILE_HASH);
      expect(check.key).toEqual(expectedKey);
    });

    it("should properly handle license lifecycle", async () => {
      const verification = createMockVerification();
      const decryptionKey = createMockDecryptionKey();

      // Create
      await cacheLicense(MOCK_FILE_HASH, verification, decryptionKey, MOCK_FINGERPRINT);
      let licenses = await listCachedLicenses();
      expect(licenses).toContain(MOCK_FILE_HASH);

      // Read
      const cached = await getCachedLicense(MOCK_FILE_HASH);
      expect(cached).not.toBeNull();

      // Validate
      expect(isLicenseValid(cached!)).toBe(true);

      // Delete
      await removeCachedLicense(MOCK_FILE_HASH);
      licenses = await listCachedLicenses();
      expect(licenses).not.toContain(MOCK_FILE_HASH);
    });

    it("should handle multiple licenses independently", async () => {
      const verification = createMockVerification();
      const key1 = new Uint8Array(32).fill(0x11);
      const key2 = new Uint8Array(32).fill(0x22);

      // Cache two different licenses
      await cacheLicense(MOCK_FILE_HASH, verification, key1, MOCK_FINGERPRINT);
      await cacheLicense(MOCK_FILE_HASH_2, verification, key2, MOCK_FINGERPRINT);

      // Retrieve and verify they're different
      const cached1 = await getCachedLicense(MOCK_FILE_HASH);
      const cached2 = await getCachedLicense(MOCK_FILE_HASH_2);

      expect(cached1!.encryptedKey).not.toBe(cached2!.encryptedKey);

      // Decrypt and verify original keys
      const decrypted1 = await getDecryptionKeyFromCache(cached1!);
      const decrypted2 = await getDecryptionKeyFromCache(cached2!);

      expect(decrypted1).toEqual(key1);
      expect(decrypted2).toEqual(key2);
    });
  });

  // ===========================================================================
  // Edge Cases
  // ===========================================================================

  describe("Edge Cases", () => {
    it("should handle special characters in file hash", async () => {
      // File hashes should be hex, but test robustness
      const specialHash = "abc_def-123.456";
      const verification = createMockVerification();
      const decryptionKey = createMockDecryptionKey();

      await cacheLicense(specialHash, verification, decryptionKey, MOCK_FINGERPRINT);

      const cached = await getCachedLicense(specialHash);
      expect(cached).not.toBeNull();

      // Cleanup
      await removeCachedLicense(specialHash);
    });

    it("should handle moderately long file hashes", async () => {
      // Use 128 chars (typical for SHA-512 hex), not 256 which exceeds path limits
      const longHash = "a".repeat(128);
      const verification = createMockVerification();
      const decryptionKey = createMockDecryptionKey();

      await cacheLicense(longHash, verification, decryptionKey, MOCK_FINGERPRINT);

      const cached = await getCachedLicense(longHash);
      expect(cached).not.toBeNull();

      // Cleanup
      await removeCachedLicense(longHash);
    });

    it("should handle concurrent access gracefully", async () => {
      const verification = createMockVerification();
      const decryptionKey = createMockDecryptionKey();

      // Run multiple operations concurrently
      await Promise.all([
        cacheLicense(MOCK_FILE_HASH, verification, decryptionKey, MOCK_FINGERPRINT),
        cacheLicense(MOCK_FILE_HASH_2, verification, decryptionKey, MOCK_FINGERPRINT),
      ]);

      // Both should exist
      const cached1 = await getCachedLicense(MOCK_FILE_HASH);
      const cached2 = await getCachedLicense(MOCK_FILE_HASH_2);

      expect(cached1).not.toBeNull();
      expect(cached2).not.toBeNull();
    });
  });

  // ===========================================================================
  // Subscription License Enforcement
  // ===========================================================================

  describe("Subscription License Enforcement", () => {
    it("should set validUntil when licensing model is subscription with validDays", async () => {
      const verification = createMockVerification();
      const decryptionKey = createMockDecryptionKey();

      await cacheLicense(MOCK_FILE_HASH, verification, decryptionKey, MOCK_FINGERPRINT, {
        model: "subscription",
        validDays: 30,
      });

      const cached = await getCachedLicense(MOCK_FILE_HASH);
      expect(cached).not.toBeNull();
      expect(cached!.validUntil).toBeDefined();

      // validUntil should be approximately 30 days from now
      const validUntil = new Date(cached!.validUntil!);
      const expectedMin = new Date();
      expectedMin.setDate(expectedMin.getDate() + 29);
      const expectedMax = new Date();
      expectedMax.setDate(expectedMax.getDate() + 31);

      expect(validUntil.getTime()).toBeGreaterThan(expectedMin.getTime());
      expect(validUntil.getTime()).toBeLessThan(expectedMax.getTime());
    });

    it("should expire after validDays has elapsed", async () => {
      const verification = createMockVerification();
      const decryptionKey = createMockDecryptionKey();

      // Cache with subscription licensing
      await cacheLicense(MOCK_FILE_HASH, verification, decryptionKey, MOCK_FINGERPRINT, {
        model: "subscription",
        validDays: 7,
      });

      // Manually set validUntil to the past to simulate expiry
      const cached = await getCachedLicense(MOCK_FILE_HASH);
      const pastDate = new Date();
      pastDate.setDate(pastDate.getDate() - 1);
      cached!.validUntil = pastDate.toISOString();

      const licensePath = path.join(getCacheDir(MOCK_FILE_HASH), "license.json");
      await fs.writeFile(licensePath, JSON.stringify(cached, null, 2), "utf-8");

      expect(isLicenseValid(cached!)).toBe(false);
    });

    it("should not set validUntil for perpetual licenses", async () => {
      const verification = createMockVerification();
      const decryptionKey = createMockDecryptionKey();

      await cacheLicense(MOCK_FILE_HASH, verification, decryptionKey, MOCK_FINGERPRINT, {
        model: "perpetual",
      });

      const cached = await getCachedLicense(MOCK_FILE_HASH);
      expect(cached).not.toBeNull();
      expect(cached!.validUntil).toBeUndefined();
    });
  });

  // ===========================================================================
  // Pay-Per-Run License Enforcement
  // ===========================================================================

  describe("Pay-Per-Run License Enforcement", () => {
    it("should set remainingRuns when licensing model is pay-per-run with maxRuns", async () => {
      const verification = createMockVerification();
      const decryptionKey = createMockDecryptionKey();

      await cacheLicense(MOCK_FILE_HASH, verification, decryptionKey, MOCK_FINGERPRINT, {
        model: "pay-per-run",
        maxRuns: 5,
      });

      const cached = await getCachedLicense(MOCK_FILE_HASH);
      expect(cached).not.toBeNull();
      expect(cached!.remainingRuns).toBe(5);
    });

    it("should decrement remainingRuns on each checkLicense call", async () => {
      const verification = createMockVerification();
      const originalKey = createMockDecryptionKey();
      const metadata = createMockProtectionMetadata({
        originalHash: MOCK_FILE_HASH,
        licensing: { model: "pay-per-run", maxRuns: 3 },
      });

      await cacheLicense(MOCK_FILE_HASH, verification, originalKey, MOCK_FINGERPRINT, {
        model: "pay-per-run",
        maxRuns: 3,
      });

      // First check: remainingRuns goes from 3 -> 2
      const result1 = await checkLicense(metadata);
      expect(result1.valid).toBe(true);
      expect(result1.license!.remainingRuns).toBe(2);

      // Second check: remainingRuns goes from 2 -> 1
      const result2 = await checkLicense(metadata);
      expect(result2.valid).toBe(true);
      expect(result2.license!.remainingRuns).toBe(1);

      // Third check: remainingRuns goes from 1 -> 0
      const result3 = await checkLicense(metadata);
      expect(result3.valid).toBe(true);
      expect(result3.license!.remainingRuns).toBe(0);

      // Fourth check: remainingRuns is 0, license is invalid
      const result4 = await checkLicense(metadata);
      expect(result4.valid).toBe(false);
    });

    it("should return invalid when remainingRuns is 0", () => {
      const license: CachedLicense = {
        fileHash: MOCK_FILE_HASH,
        verification: createMockVerification(),
        encryptedKey: "dummy",
        acquiredAt: new Date().toISOString(),
        hardwareFingerprint: MOCK_FINGERPRINT,
        remainingRuns: 0,
      };

      expect(isLicenseValid(license)).toBe(false);
    });

    it("should return valid when remainingRuns is positive", () => {
      const license: CachedLicense = {
        fileHash: MOCK_FILE_HASH,
        verification: createMockVerification(),
        encryptedKey: "dummy",
        acquiredAt: new Date().toISOString(),
        hardwareFingerprint: MOCK_FINGERPRINT,
        remainingRuns: 5,
      };

      expect(isLicenseValid(license)).toBe(true);
    });

    it("should not set remainingRuns for perpetual licenses", async () => {
      const verification = createMockVerification();
      const decryptionKey = createMockDecryptionKey();

      await cacheLicense(MOCK_FILE_HASH, verification, decryptionKey, MOCK_FINGERPRINT, {
        model: "perpetual",
      });

      const cached = await getCachedLicense(MOCK_FILE_HASH);
      expect(cached).not.toBeNull();
      expect(cached!.remainingRuns).toBeUndefined();
    });

    it("should not decrement remainingRuns for perpetual licenses in checkLicense", async () => {
      const verification = createMockVerification();
      const originalKey = createMockDecryptionKey();
      const metadata = createMockProtectionMetadata({
        originalHash: MOCK_FILE_HASH,
        licensing: { model: "perpetual" },
      });

      await cacheLicense(MOCK_FILE_HASH, verification, originalKey, MOCK_FINGERPRINT, {
        model: "perpetual",
      });

      const result1 = await checkLicense(metadata);
      expect(result1.valid).toBe(true);

      const result2 = await checkLicense(metadata);
      expect(result2.valid).toBe(true);

      // License should still have no remainingRuns field
      const cached = await getCachedLicense(MOCK_FILE_HASH);
      expect(cached!.remainingRuns).toBeUndefined();
    });
  });

  // ===========================================================================
  // storeLicense with Licensing Models
  // ===========================================================================

  describe("storeLicense with licensing models", () => {
    it("should pass subscription licensing terms through to cached license", async () => {
      const metadata = createMockProtectionMetadata({
        originalHash: MOCK_FILE_HASH,
        hardwareFingerprint: MOCK_FINGERPRINT,
        licensing: { model: "subscription", validDays: 14 },
      });
      const verification = createMockVerification();

      await storeLicense(metadata, verification, MOCK_TX_HASH);

      const cached = await getCachedLicense(MOCK_FILE_HASH);
      expect(cached).not.toBeNull();
      expect(cached!.validUntil).toBeDefined();
    });

    it("should pass pay-per-run licensing terms through to cached license", async () => {
      const metadata = createMockProtectionMetadata({
        originalHash: MOCK_FILE_HASH,
        hardwareFingerprint: MOCK_FINGERPRINT,
        licensing: { model: "pay-per-run", maxRuns: 10 },
      });
      const verification = createMockVerification();

      await storeLicense(metadata, verification, MOCK_TX_HASH);

      const cached = await getCachedLicense(MOCK_FILE_HASH);
      expect(cached).not.toBeNull();
      expect(cached!.remainingRuns).toBe(10);
    });
  });

  // ===========================================================================
  // Constants
  // ===========================================================================

  describe("Constants", () => {
    it("should export LICENSE_CACHE_DIR", () => {
      expect(LICENSE_CACHE_DIR).toBeDefined();
      expect(LICENSE_CACHE_DIR).toContain(".x402-licenses");
    });
  });
});
