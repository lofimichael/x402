/**
 * Protect Command
 *
 * Transforms an executable into an x402-signed binary.
 */

import * as fs from "fs/promises";
import * as path from "path";
import type {
  ProtectConfig,
  ProtectResult,
  ProtectionMetadata,
  PaymentX402,
  HexString,
} from "@x402-sign/core";
import {
  PROTECTION_VERSION,
  X402_MAGIC,
  X402_MAGIC_STR,
  USDC_ADDRESSES,
  FACILITATOR_URLS,
  computeFileHash,
  encryptPayload,
  generateRandomBytes,
  bytesToHex,
  signMetadata,
} from "@x402-sign/core";
import {
  parseExecutable,
  detectFormat,
  getPlatform,
  formatFileSize,
} from "../parsers/index.js";

// =============================================================================
// Protection Implementation
// =============================================================================

/**
 * Protect an executable file with x402 payment verification
 */
export async function protectExecutable(
  config: ProtectConfig
): Promise<ProtectResult> {
  try {
    // Read input file
    const inputBuffer = await fs.readFile(config.input);
    const buffer = new Uint8Array(inputBuffer);

    // Detect and parse executable
    const format = detectFormat(buffer);
    if (!format) {
      return {
        success: false,
        outputPath: config.output,
        originalHash: "",
        protectedHash: "",
        metadata: {} as ProtectionMetadata,
        error: "Unsupported executable format",
      };
    }

    const parseResult = parseExecutable(buffer);
    if (!parseResult.success) {
      return {
        success: false,
        outputPath: config.output,
        originalHash: "",
        protectedHash: "",
        metadata: {} as ProtectionMetadata,
        error: parseResult.error,
      };
    }

    const parsed = parseResult.data;

    // Compute file hash
    const originalHash = computeFileHash(buffer);

    // Build resource name
    const resource = config.resource || path.basename(config.input);

    // Build v2 payment entry
    const payment = buildPaymentEntry(config);

    // Generate encryption key (for protection, we use a random key)
    // The actual decryption key will be derived from the payment transaction
    const protectionKey = generateRandomBytes(32);

    // Build partial metadata (without encrypted payload info yet)
    const partialMetadata: Pick<ProtectionMetadata, "version" | "resource" | "originalHash"> & Omit<ProtectionMetadata, "nonce" | "encryptedPayloadSize"> = {
      version: PROTECTION_VERSION,
      magic: X402_MAGIC_STR,
      resource,
      originalHash,
      originalEntryPoint: parsed.entryPoint,
      encryptedPayloadOffset: 0, // Will be updated
      format,
      createdAt: new Date().toISOString(),
      hardwareFingerprint: config.hardwareBind ? "REQUIRED" : undefined,
      payments: [payment],
      licensing: {
        model: config.licensingModel || "perpetual",
        maxRuns: config.maxRuns ?? null,
        validDays: config.validDays ?? null,
      },
    };

    // Encrypt the original executable
    const { encrypted, nonce } = encryptPayload(buffer, protectionKey, partialMetadata);

    // Complete metadata (without signature — we need final offset first)
    const metadata: ProtectionMetadata = {
      ...partialMetadata,
      nonce,
      encryptedPayloadSize: encrypted.length,
    };

    // Build protected executable to compute the real encryptedPayloadOffset
    // We build once unsigned to get the offset, then rebuild with signature if needed
    const unsignedBuffer = buildProtectedExecutable(
      parsed,
      encrypted,
      metadata,
      protectionKey
    );

    // Finalize the offset before signing
    metadata.encryptedPayloadOffset = unsignedBuffer.length - encrypted.length;

    // Sign metadata if signing key is provided (now with correct offset)
    if (config.signingKey) {
      metadata.signature = signMetadata(metadata, config.signingKey);
    }

    // Rebuild protected executable with final metadata (including signature)
    const protectedBuffer = buildProtectedExecutable(
      parsed,
      encrypted,
      metadata,
      protectionKey
    );

    // Update offset again since signature changes metadata size
    metadata.encryptedPayloadOffset = protectedBuffer.length - encrypted.length;

    // Compute protected file hash
    const protectedHash = computeFileHash(protectedBuffer);

    // Write output file
    await fs.writeFile(config.output, protectedBuffer);

    return {
      success: true,
      outputPath: config.output,
      originalHash,
      protectedHash,
      metadata,
    };
  } catch (error) {
    return {
      success: false,
      outputPath: config.output,
      originalHash: "",
      protectedHash: "",
      metadata: {} as ProtectionMetadata,
      error: error instanceof Error ? error.message : String(error),
    };
  }
}

/**
 * Build a v2 payment entry from config
 */
function buildPaymentEntry(config: ProtectConfig): PaymentX402 {
  // Convert price to smallest units (6 decimals for USDC)
  const priceFloat = parseFloat(config.price);
  const amountInUnits = BigInt(Math.round(priceFloat * 1_000_000));

  return {
    protocol: "x402",
    network: config.network,
    payTo: config.payTo,
    amount: amountInUnits.toString(),
    asset: USDC_ADDRESSES[config.network],
    facilitator: config.facilitator || FACILITATOR_URLS[config.network],
  };
}

/**
 * Build the protected executable
 *
 * Structure:
 * [Stub Code] [Metadata JSON] [Encrypted Payload]
 *
 * For now, we'll create a simple wrapper that:
 * 1. Contains the metadata as JSON
 * 2. Appends the encrypted payload
 *
 * The Rust stub will be integrated later.
 */
function buildProtectedExecutable(
  parsed: import("@x402-sign/core").ParsedExecutable,
  encryptedPayload: Uint8Array,
  metadata: ProtectionMetadata,
  protectionKey: Uint8Array
): Uint8Array {
  // Serialize metadata to JSON
  const metadataJson = JSON.stringify(metadata);
  const metadataBytes = new TextEncoder().encode(metadataJson);

  // Build marker for metadata location
  // Format: [X402_MAGIC (4)] [metadata_length (4)] [metadata] [encrypted_payload]
  const markerSize = 8; // 4 bytes magic + 4 bytes length

  // For initial version, we'll append to the original binary
  // The stub will be prepended in the Rust implementation
  const totalSize =
    parsed.buffer.length + markerSize + metadataBytes.length + encryptedPayload.length;

  const result = new Uint8Array(totalSize);
  let offset = 0;

  // Copy original binary (will be replaced by stub in full implementation)
  result.set(parsed.buffer, offset);
  offset += parsed.buffer.length;

  // Write magic
  result.set(X402_MAGIC, offset);
  offset += 4;

  // Write metadata length (little-endian)
  const metaLengthView = new DataView(result.buffer, offset, 4);
  metaLengthView.setUint32(0, metadataBytes.length, true);
  offset += 4;

  // Write metadata
  result.set(metadataBytes, offset);
  offset += metadataBytes.length;

  // Write encrypted payload
  result.set(encryptedPayload, offset);

  // Store protection key in a way the stub can access
  // In full implementation, this would be embedded differently
  // For now, we'll rely on the payment verification flow

  return result;
}

// =============================================================================
// CLI Interface
// =============================================================================

export interface ProtectOptions {
  input: string;
  output?: string;
  payTo: string;
  price: string;
  network: string;
  facilitator?: string;
  description?: string;
  hardwareBind?: boolean;
  licensingModel?: string;
  maxRuns?: number;
  validDays?: number;
  resource?: string;
  signingKey?: string;
}

/**
 * Execute protect command from CLI options
 */
export async function executeProtect(options: ProtectOptions): Promise<void> {
  // Validate options
  if (!options.input) {
    throw new Error("Input file is required");
  }
  if (!options.payTo) {
    throw new Error("Payment address (--pay-to) is required");
  }
  if (!options.price) {
    throw new Error("Price (--price) is required");
  }

  // Validate address format
  if (!options.payTo.startsWith("0x") || options.payTo.length !== 42) {
    throw new Error("Invalid payment address format. Expected 0x followed by 40 hex characters.");
  }

  // Validate price
  const price = parseFloat(options.price);
  if (isNaN(price) || price <= 0) {
    throw new Error("Invalid price. Must be a positive number.");
  }

  // Validate network
  const validNetworks = ["base", "base-sepolia", "ethereum", "ethereum-sepolia"];
  if (!validNetworks.includes(options.network)) {
    throw new Error(`Invalid network. Must be one of: ${validNetworks.join(", ")}`);
  }

  // Determine output path
  const output = options.output || generateOutputPath(options.input);

  // Build config
  const config: ProtectConfig = {
    input: options.input,
    output,
    payTo: options.payTo as HexString,
    price: options.price,
    currency: "USDC",
    network: options.network as ProtectConfig["network"],
    facilitator: options.facilitator,
    description: options.description,
    hardwareBind: options.hardwareBind ?? true, // Default to hardware binding
    licensingModel: (options.licensingModel as ProtectConfig["licensingModel"]) || "perpetual",
    maxRuns: options.maxRuns,
    validDays: options.validDays,
    resource: options.resource,
    signingKey: options.signingKey,
  };

  // Execute protection
  const result = await protectExecutable(config);

  if (!result.success) {
    throw new Error(result.error || "Protection failed");
  }

  // Output result
  console.log("\n✅ Protection successful!\n");
  console.log(`  Input:        ${options.input}`);
  console.log(`  Output:       ${result.outputPath}`);
  console.log(`  Resource:     ${result.metadata.resource}`);
  console.log(`  Original:     ${result.originalHash.slice(0, 16)}...`);
  console.log(`  Protected:    ${result.protectedHash.slice(0, 16)}...`);
  console.log(`  Price:        ${options.price} USDC`);
  console.log(`  Network:      ${options.network}`);
  console.log(`  Pay To:       ${options.payTo.slice(0, 10)}...${options.payTo.slice(-8)}`);
  console.log(`  License:      ${result.metadata.licensing.model}`);
  console.log(`  Hardware:     ${config.hardwareBind ? "Bound" : "Not bound"}`);
  console.log("");
}

/**
 * Generate output path from input path
 */
function generateOutputPath(input: string): string {
  const ext = path.extname(input);
  const base = path.basename(input, ext);
  const dir = path.dirname(input);
  return path.join(dir, `${base}-protected${ext}`);
}
