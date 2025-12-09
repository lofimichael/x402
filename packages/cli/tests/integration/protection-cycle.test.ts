/**
 * Protection Cycle Integration Tests
 *
 * Tests the full protect → inspect → verify cycle using real test binaries
 * compiled from the Rust stubs package.
 *
 * These tests verify that:
 * 1. Real executables can be protected
 * 2. Protection metadata is correctly embedded
 * 3. Inspection correctly reads the metadata
 * 4. Protected files have expected structure
 */

import { describe, it, expect, beforeAll, afterAll } from "vitest";
import * as fs from "fs/promises";
import * as path from "path";
import { protectExecutable } from "../../src/commands/protect.js";
import { inspectFile } from "../../src/commands/inspect.js";
import type { ProtectConfig, HexString } from "@x402-protect/core";

// =============================================================================
// Test Configuration
// =============================================================================

const STUBS_DIR = path.resolve(__dirname, "../../../stubs");
const TEST_BINARIES_DIR = path.join(STUBS_DIR, "target/release");
const TEMP_DIR = path.join(__dirname, "../.temp");

const TEST_PAY_TO: HexString = "0x1234567890123456789012345678901234567890";
const TEST_PRICE = "0.01";
const TEST_NETWORK = "base-sepolia";

// Track temp files for cleanup
const tempFiles: string[] = [];

// =============================================================================
// Test Utilities
// =============================================================================

async function ensureTestBinariesBuilt(): Promise<boolean> {
  try {
    const exit42Path = path.join(TEST_BINARIES_DIR, "test-exit42");
    const helloPath = path.join(TEST_BINARIES_DIR, "test-hello");

    await fs.access(exit42Path);
    await fs.access(helloPath);
    return true;
  } catch {
    console.warn("Test binaries not found. Run: cd packages/stubs && cargo build --release --bin test-exit42 --bin test-hello");
    return false;
  }
}

async function createTempDir(): Promise<void> {
  await fs.mkdir(TEMP_DIR, { recursive: true });
}

async function cleanupTempFiles(): Promise<void> {
  for (const file of tempFiles) {
    try {
      await fs.unlink(file);
    } catch {
      // Ignore cleanup errors
    }
  }
  try {
    await fs.rmdir(TEMP_DIR);
  } catch {
    // Ignore cleanup errors
  }
}

function getTempPath(name: string): string {
  const tempPath = path.join(TEMP_DIR, name);
  tempFiles.push(tempPath);
  return tempPath;
}

// =============================================================================
// Test Fixtures
// =============================================================================

interface TestBinary {
  name: string;
  path: string;
  expectedFormat: string;
  expectedPlatform: string;
}

async function getTestBinaries(): Promise<TestBinary[]> {
  const binaries: TestBinary[] = [];

  // Determine expected format/platform based on current OS
  const platform = process.platform;
  let expectedFormat: string;
  let expectedPlatform: string;

  switch (platform) {
    case "darwin":
      expectedFormat = "macho";
      expectedPlatform = "macOS";
      break;
    case "linux":
      expectedFormat = "elf";
      expectedPlatform = "Linux";
      break;
    case "win32":
      expectedFormat = "pe";
      expectedPlatform = "Windows";
      break;
    default:
      expectedFormat = "unknown";
      expectedPlatform = "Unknown";
  }

  // test-exit42 binary
  const exit42Path = path.join(TEST_BINARIES_DIR, "test-exit42");
  try {
    await fs.access(exit42Path);
    binaries.push({
      name: "test-exit42",
      path: exit42Path,
      expectedFormat,
      expectedPlatform,
    });
  } catch {
    // Binary not available
  }

  // test-hello binary
  const helloPath = path.join(TEST_BINARIES_DIR, "test-hello");
  try {
    await fs.access(helloPath);
    binaries.push({
      name: "test-hello",
      path: helloPath,
      expectedFormat,
      expectedPlatform,
    });
  } catch {
    // Binary not available
  }

  return binaries;
}

// Helper to skip test if binaries unavailable
function skipIfNoBinaries(binariesAvailable: boolean, testBinaries: TestBinary[]): void {
  if (!binariesAvailable || testBinaries.length === 0) {
    console.log("Skipping: test binaries not available");
    return;
  }
}

// =============================================================================
// Tests
// =============================================================================

describe("Protection Cycle", () => {
  let testBinaries: TestBinary[];
  let binariesAvailable: boolean;

  beforeAll(async () => {
    await createTempDir();
    binariesAvailable = await ensureTestBinariesBuilt();
    testBinaries = await getTestBinaries();
  });

  afterAll(async () => {
    await cleanupTempFiles();
  });

  describe("Protect Command", () => {
    it("should protect test-exit42 binary", async () => {
      if (!binariesAvailable || testBinaries.length === 0) return;

      const binary = testBinaries.find((b) => b.name === "test-exit42");
      if (!binary) {
        expect.fail("test-exit42 binary not found");
        return;
      }

      const outputPath = getTempPath("test-exit42-protected");

      const config: ProtectConfig = {
        input: binary.path,
        output: outputPath,
        payTo: TEST_PAY_TO,
        price: TEST_PRICE,
        currency: "USDC",
        network: TEST_NETWORK,
        hardwareBind: false,
      };

      const result = await protectExecutable(config);

      expect(result.success).toBe(true);
      expect(result.error).toBeUndefined();
      expect(result.originalHash).toHaveLength(64);
      expect(result.protectedHash).toHaveLength(64);
      expect(result.originalHash).not.toBe(result.protectedHash);

      // Verify output file exists and is larger
      const outputStats = await fs.stat(outputPath);
      const inputStats = await fs.stat(binary.path);
      expect(outputStats.size).toBeGreaterThan(inputStats.size);

      // Verify metadata structure
      expect(result.metadata.version).toBe(1);
      expect(result.metadata.format).toBe(binary.expectedFormat);
      expect(result.metadata.originalHash).toBe(result.originalHash);
      expect(result.metadata.requirements.payTo).toBe(TEST_PAY_TO);
      expect(result.metadata.requirements.network).toBe(TEST_NETWORK);
    });

    it("should protect test-hello binary", async () => {
      if (!binariesAvailable || testBinaries.length === 0) return;

      const binary = testBinaries.find((b) => b.name === "test-hello");
      if (!binary) {
        expect.fail("test-hello binary not found");
        return;
      }

      const outputPath = getTempPath("test-hello-protected");

      const config: ProtectConfig = {
        input: binary.path,
        output: outputPath,
        payTo: TEST_PAY_TO,
        price: "1.50",
        currency: "USDC",
        network: "base",
        description: "Test hello world binary",
        hardwareBind: true,
      };

      const result = await protectExecutable(config);

      expect(result.success).toBe(true);
      expect(result.metadata.requirements.description).toBe("Test hello world binary");
      expect(result.metadata.hardwareFingerprint).toBe("REQUIRED");
    });

    it("should fail gracefully for invalid file", async () => {
      const outputPath = getTempPath("invalid-protected");

      // Create an invalid file
      const invalidPath = getTempPath("invalid-input.txt");
      await fs.writeFile(invalidPath, "this is not an executable");

      const config: ProtectConfig = {
        input: invalidPath,
        output: outputPath,
        payTo: TEST_PAY_TO,
        price: TEST_PRICE,
        currency: "USDC",
        network: TEST_NETWORK,
      };

      const result = await protectExecutable(config);

      expect(result.success).toBe(false);
      expect(result.error).toBeDefined();
    });
  });

  describe("Inspect Command", () => {
    it("should detect unprotected binary", async () => {
      if (!binariesAvailable || testBinaries.length === 0) return;

      const binary = testBinaries[0];
      const result = await inspectFile(binary.path);

      expect(result.isProtected).toBe(false);
      expect(result.format).toBe(binary.expectedFormat);
      expect(result.fileSize).toBeGreaterThan(0);
    });

    it("should inspect protected binary and find metadata", async () => {
      if (!binariesAvailable || testBinaries.length === 0) return;

      const binary = testBinaries.find((b) => b.name === "test-exit42");
      if (!binary) {
        expect.fail("test-exit42 binary not found");
        return;
      }

      // First protect the binary
      const protectedPath = getTempPath("test-exit42-for-inspect");

      const config: ProtectConfig = {
        input: binary.path,
        output: protectedPath,
        payTo: TEST_PAY_TO,
        price: "2.99",
        currency: "USDC",
        network: TEST_NETWORK,
      };

      const protectResult = await protectExecutable(config);
      expect(protectResult.success).toBe(true);

      // Now inspect
      const inspectResult = await inspectFile(protectedPath);

      expect(inspectResult.isProtected).toBe(true);
      expect(inspectResult.metadata).toBeDefined();
      expect(inspectResult.metadata?.version).toBe(1);
      expect(inspectResult.metadata?.requirements.payTo).toBe(TEST_PAY_TO);
      expect(inspectResult.metadata?.requirements.maxAmountRequired).toBe("2990000"); // 2.99 * 1_000_000
      expect(inspectResult.metadata?.requirements.network).toBe(TEST_NETWORK);
      expect(inspectResult.metadata?.originalHash).toBe(protectResult.originalHash);
    });

    it("should handle non-existent file gracefully", async () => {
      const result = await inspectFile("/non/existent/path");

      expect(result.isProtected).toBe(false);
      expect(result.error).toBeDefined();
    });
  });

  describe("Full Protection Cycle", () => {
    it("should complete full protect -> inspect cycle", async () => {
      if (!binariesAvailable || testBinaries.length === 0) return;

      for (const binary of testBinaries) {
        // Step 1: Protect
        const protectedPath = getTempPath(`${binary.name}-cycle`);
        const protectResult = await protectExecutable({
          input: binary.path,
          output: protectedPath,
          payTo: TEST_PAY_TO,
          price: "0.50",
          currency: "USDC",
          network: TEST_NETWORK,
        });

        expect(protectResult.success).toBe(true);

        // Step 2: Inspect
        const inspectResult = await inspectFile(protectedPath);

        expect(inspectResult.isProtected).toBe(true);
        expect(inspectResult.metadata?.originalHash).toBe(protectResult.originalHash);

        // Step 3: Verify metadata matches
        expect(inspectResult.metadata?.nonce).toBe(protectResult.metadata.nonce);
        expect(inspectResult.metadata?.format).toBe(binary.expectedFormat);
      }
    });

    it("should preserve original hash across protection", async () => {
      if (!binariesAvailable || testBinaries.length === 0) return;

      const binary = testBinaries[0];

      // Protect twice with same input
      const protected1 = getTempPath(`${binary.name}-hash-test-1`);
      const protected2 = getTempPath(`${binary.name}-hash-test-2`);

      const result1 = await protectExecutable({
        input: binary.path,
        output: protected1,
        payTo: TEST_PAY_TO,
        price: TEST_PRICE,
        currency: "USDC",
        network: TEST_NETWORK,
      });

      const result2 = await protectExecutable({
        input: binary.path,
        output: protected2,
        payTo: TEST_PAY_TO,
        price: TEST_PRICE,
        currency: "USDC",
        network: TEST_NETWORK,
      });

      // Original hashes should be identical
      expect(result1.originalHash).toBe(result2.originalHash);
    });
  });

  describe("Metadata Integrity", () => {
    it("should include all required metadata fields", async () => {
      if (!binariesAvailable || testBinaries.length === 0) return;

      const binary = testBinaries[0];
      const protectedPath = getTempPath(`${binary.name}-metadata-test`);

      const result = await protectExecutable({
        input: binary.path,
        output: protectedPath,
        payTo: TEST_PAY_TO,
        price: "9.99",
        currency: "USDC",
        network: "base",
        description: "Metadata integrity test",
        hardwareBind: true,
      });

      expect(result.success).toBe(true);

      const { metadata } = result;

      // Check all required fields
      expect(metadata.version).toBeDefined();
      expect(metadata.magic).toBeDefined();
      expect(metadata.requirements).toBeDefined();
      expect(metadata.facilitator).toBeDefined();
      expect(metadata.originalHash).toBeDefined();
      expect(metadata.originalEntryPoint).toBeDefined();
      expect(metadata.encryptedPayloadOffset).toBeDefined();
      expect(metadata.encryptedPayloadSize).toBeDefined();
      expect(metadata.format).toBeDefined();
      expect(metadata.nonce).toBeDefined();
      expect(metadata.createdAt).toBeDefined();

      // Check requirements structure
      const { requirements } = metadata;
      expect(requirements.scheme).toBe("exact");
      expect(requirements.network).toBe("base");
      expect(requirements.maxAmountRequired).toBe("9990000"); // 9.99 USDC
      expect(requirements.asset).toBeDefined();
      expect(requirements.payTo).toBe(TEST_PAY_TO);
      expect(requirements.resource).toMatch(/^x402-/);
      expect(requirements.description).toBe("Metadata integrity test");
    });

    it("should have valid nonce format", async () => {
      if (!binariesAvailable || testBinaries.length === 0) return;

      const binary = testBinaries[0];
      const protectedPath = getTempPath(`${binary.name}-nonce-test`);

      const result = await protectExecutable({
        input: binary.path,
        output: protectedPath,
        payTo: TEST_PAY_TO,
        price: TEST_PRICE,
        currency: "USDC",
        network: TEST_NETWORK,
      });

      expect(result.success).toBe(true);

      // Nonce should be 24 hex chars (12 bytes)
      expect(result.metadata.nonce).toMatch(/^[0-9a-f]{24}$/);
    });
  });
});
