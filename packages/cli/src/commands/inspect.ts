/**
 * Inspect Command
 *
 * Displays protection metadata from an x402-signed binary.
 */

import * as fs from "fs/promises";
import type { ProtectionMetadata, PaymentX402, PaymentMpp } from "@x402-sign/core";
import { X402_MAGIC, verifyMetadataSignature } from "@x402-sign/core";
import {
  parseExecutable,
  detectFormat,
  getPlatform,
  formatFileSize,
} from "../parsers/index.js";

// =============================================================================
// Inspection Implementation
// =============================================================================

export interface InspectionResult {
  isProtected: boolean;
  format: string | null;
  platform: string | null;
  fileSize: number;
  metadata?: ProtectionMetadata;
  error?: string;
}

/**
 * Inspect a file to determine if it's x402-signed
 */
export async function inspectFile(filePath: string): Promise<InspectionResult> {
  try {
    const inputBuffer = await fs.readFile(filePath);
    const buffer = new Uint8Array(inputBuffer);

    // Detect format
    const format = detectFormat(buffer);

    // Search for x402 magic marker
    const magicResult = findX402Magic(buffer);

    if (!magicResult.found) {
      return {
        isProtected: false,
        format,
        platform: format ? getPlatform(format) : null,
        fileSize: buffer.length,
      };
    }

    // Parse metadata
    const metadata = parseMetadata(buffer, magicResult.offset);

    if (!metadata) {
      return {
        isProtected: true,
        format,
        platform: format ? getPlatform(format) : null,
        fileSize: buffer.length,
        error: "Found x402 marker but could not parse metadata",
      };
    }

    return {
      isProtected: true,
      format,
      platform: format ? getPlatform(format) : null,
      fileSize: buffer.length,
      metadata,
    };
  } catch (error) {
    return {
      isProtected: false,
      format: null,
      platform: null,
      fileSize: 0,
      error: error instanceof Error ? error.message : String(error),
    };
  }
}

/**
 * Find x402 magic marker in buffer
 *
 * Searches backwards from end of file for magic bytes.
 * Validates candidates by checking that the following bytes represent
 * a plausible metadata length to avoid false positives (e.g., "x402"
 * appearing in JSON strings like the default description).
 */
function findX402Magic(buffer: Uint8Array): { found: boolean; offset: number } {
  const MAX_REASONABLE_METADATA_SIZE = 1024 * 1024; // 1MB max metadata

  // Search from the end backwards (magic is after original binary)
  for (let i = buffer.length - X402_MAGIC.length; i >= 0; i--) {
    // Check if magic bytes match at this position
    let match = true;
    for (let j = 0; j < X402_MAGIC.length; j++) {
      if (buffer[i + j] !== X402_MAGIC[j]) {
        match = false;
        break;
      }
    }

    if (match) {
      // Validate: next 4 bytes should be a reasonable metadata length
      const lengthOffset = i + X402_MAGIC.length;
      if (lengthOffset + 4 <= buffer.length) {
        const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
        const candidateLength = view.getUint32(lengthOffset, true);

        // Metadata length should be reasonable:
        // - Greater than 0 (must have some metadata)
        // - Less than 1MB (reasonable upper bound)
        // - Fits within remaining file space
        const metadataEnd = lengthOffset + 4 + candidateLength;
        if (
          candidateLength > 0 &&
          candidateLength < MAX_REASONABLE_METADATA_SIZE &&
          metadataEnd <= buffer.length
        ) {
          return { found: true, offset: i };
        }
      }
      // Invalid length - this was a false positive (e.g., "x402" in JSON string)
      // Continue searching backwards for the real magic marker
    }
  }

  return { found: false, offset: -1 };
}

/**
 * Parse protection metadata from buffer
 */
function parseMetadata(
  buffer: Uint8Array,
  magicOffset: number
): ProtectionMetadata | null {
  try {
    // Read metadata length (4 bytes after magic)
    const lengthOffset = magicOffset + X402_MAGIC.length;
    if (lengthOffset + 4 > buffer.length) {
      return null;
    }

    const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
    const metadataLength = view.getUint32(lengthOffset, true);

    // Read metadata JSON
    const metadataStart = lengthOffset + 4;
    const metadataEnd = metadataStart + metadataLength;

    if (metadataEnd > buffer.length) {
      return null;
    }

    const metadataBytes = buffer.slice(metadataStart, metadataEnd);
    const metadataJson = new TextDecoder("utf-8").decode(metadataBytes);

    return JSON.parse(metadataJson) as ProtectionMetadata;
  } catch {
    return null;
  }
}

// =============================================================================
// CLI Interface
// =============================================================================

export interface InspectOptions {
  file: string;
  json?: boolean;
}

/**
 * Execute inspect command from CLI options
 */
export async function executeInspect(options: InspectOptions): Promise<void> {
  const result = await inspectFile(options.file);

  if (options.json) {
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  console.log("\n📋 File Inspection Results\n");
  console.log(`  File:         ${options.file}`);
  console.log(`  Size:         ${formatFileSize(result.fileSize)}`);
  console.log(`  Format:       ${result.format || "Unknown"}`);
  console.log(`  Platform:     ${result.platform || "Unknown"}`);
  console.log(`  Protected:    ${result.isProtected ? "✅ Yes" : "❌ No"}`);

  if (result.error) {
    console.log(`\n  ⚠️  Error: ${result.error}`);
  }

  if (result.metadata) {
    const meta = result.metadata;

    console.log("\n📦 Protection Metadata\n");
    console.log(`  Version:      ${meta.version}`);
    console.log(`  Resource:     ${meta.resource}`);
    console.log(`  Created:      ${meta.createdAt}`);
    console.log(`  Original:     ${meta.originalHash.slice(0, 16)}...`);
    console.log(`  Format:       ${meta.format}`);
    console.log(`  Hardware:     ${meta.hardwareFingerprint ? "Bound" : "Not bound"}`);

    console.log("\n📜 Licensing\n");
    console.log(`  Model:        ${meta.licensing.model}`);
    if (meta.licensing.maxRuns != null) {
      console.log(`  Max Runs:     ${meta.licensing.maxRuns}`);
    }
    if (meta.licensing.validDays != null) {
      console.log(`  Valid Days:   ${meta.licensing.validDays}`);
    }

    if (meta.signature) {
      console.log("\n🔏 Signature\n");
      console.log(`  Algorithm:    ${meta.signature.algorithm}`);
      console.log(`  Public Key:   ${meta.signature.publicKey.slice(0, 16)}...`);
      console.log(`  Signed At:    ${meta.signature.signedAt}`);

      try {
        const isValid = verifyMetadataSignature(meta);
        console.log(`  Verified:     ${isValid ? "✅ Valid" : "❌ Invalid"}`);
      } catch {
        console.log(`  Verified:     ❌ Invalid (verification error)`);
      }
    }

    console.log("\n💳 Payment Options\n");
    for (const payment of meta.payments) {
      if (payment.protocol === "x402") {
        const p = payment as PaymentX402;
        console.log(`  [x402] ${p.network} — ${formatAmount(p.amount)} USDC → ${p.payTo}`);
        if (p.facilitator) {
          console.log(`         Facilitator: ${p.facilitator}`);
        }
      } else if (payment.protocol === "mpp") {
        const p = payment as PaymentMpp;
        console.log(`  [mpp]  ${p.currency.toUpperCase()} ${p.amount} → ${p.stripeProfile}`);
      }
    }
  }

  console.log("");
}

/**
 * Format amount from smallest units to human-readable
 */
function formatAmount(amountInUnits: string, decimals = 6): string {
  const amount = BigInt(amountInUnits);
  const divisor = BigInt(10 ** decimals);
  const whole = amount / divisor;
  const fraction = amount % divisor;
  const fractionStr = fraction.toString().padStart(decimals, "0").replace(/0+$/, "");
  return fractionStr ? `${whole}.${fractionStr}` : whole.toString();
}
