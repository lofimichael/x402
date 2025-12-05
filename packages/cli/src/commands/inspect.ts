/**
 * Inspect Command
 *
 * Displays protection metadata from an x402-protected binary.
 */

import * as fs from "fs/promises";
import type { ProtectionMetadata } from "@x402-protect/core";
import { X402_MAGIC, PROTECTION_VERSION } from "@x402-protect/core";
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
 * Inspect a file to determine if it's x402-protected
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
 */
function findX402Magic(buffer: Uint8Array): { found: boolean; offset: number } {
  // Search from the end backwards (magic is after original binary)
  for (let i = buffer.length - X402_MAGIC.length; i >= 0; i--) {
    let match = true;
    for (let j = 0; j < X402_MAGIC.length; j++) {
      if (buffer[i + j] !== X402_MAGIC[j]) {
        match = false;
        break;
      }
    }
    if (match) {
      return { found: true, offset: i };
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
    const req = meta.requirements;

    console.log("\n📦 Protection Metadata\n");
    console.log(`  Version:      ${meta.version}`);
    console.log(`  Created:      ${meta.createdAt}`);
    console.log(`  Original:     ${meta.originalHash.slice(0, 16)}...`);
    console.log(`  Format:       ${meta.format}`);
    console.log(`  Hardware:     ${meta.hardwareFingerprint ? "Bound" : "Not bound"}`);

    console.log("\n💳 Payment Requirements\n");
    console.log(`  Network:      ${req.network}`);
    console.log(`  Amount:       ${formatAmount(req.maxAmountRequired)} USDC`);
    console.log(`  Pay To:       ${req.payTo}`);
    console.log(`  Resource:     ${req.resource}`);
    console.log(`  Description:  ${req.description}`);
    console.log(`  Timeout:      ${req.maxTimeoutSeconds}s`);

    console.log("\n🔗 Facilitator\n");
    console.log(`  URL:          ${meta.facilitator}`);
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
