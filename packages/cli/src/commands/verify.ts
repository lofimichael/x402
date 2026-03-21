/**
 * Verify Command
 *
 * Verifies payment status and/or signature for an x402-signed binary.
 * Supports subcommands: `verify license`, `verify signature`, or plain `verify` (both).
 */

import * as fs from "fs/promises";
import type { CachedLicense, ProtectionMetadata, PaymentX402, PaymentMpp } from "@x402-sign/core";
import {
  getCachedLicense,
  isLicenseValid,
  checkLicense,
  verifyMetadataSignature,
} from "@x402-sign/core";
import { inspectFile } from "./inspect.js";

// =============================================================================
// Verification Implementation
// =============================================================================

export interface VerifyResult {
  hasLicense: boolean;
  isValid: boolean;
  license?: CachedLicense;
  metadata?: ProtectionMetadata;
  error?: string;
}

export interface SignatureVerifyResult {
  hasSignature: boolean;
  isValid: boolean;
  publicKey?: string;
  algorithm?: string;
  signedAt?: string;
  metadata?: ProtectionMetadata;
  error?: string;
}

/**
 * Verify license status for a protected file
 */
export async function verifyLicense(filePath: string): Promise<VerifyResult> {
  try {
    // First inspect the file
    const inspection = await inspectFile(filePath);

    if (!inspection.isProtected || !inspection.metadata) {
      return {
        hasLicense: false,
        isValid: false,
        error: "File is not x402-signed",
      };
    }

    const metadata = inspection.metadata;

    // Check for cached license
    const licenseCheck = await checkLicense(metadata);

    return {
      hasLicense: licenseCheck.valid,
      isValid: licenseCheck.valid,
      license: licenseCheck.license,
      metadata,
    };
  } catch (error) {
    return {
      hasLicense: false,
      isValid: false,
      error: error instanceof Error ? error.message : String(error),
    };
  }
}

/**
 * Verify Ed25519 signature on a protected file's metadata
 */
export async function verifySignature(filePath: string): Promise<SignatureVerifyResult> {
  try {
    const inspection = await inspectFile(filePath);

    if (!inspection.isProtected || !inspection.metadata) {
      return {
        hasSignature: false,
        isValid: false,
        error: "File is not x402-signed",
      };
    }

    const metadata = inspection.metadata;

    if (!metadata.signature) {
      return {
        hasSignature: false,
        isValid: false,
        metadata,
        error: "Metadata does not contain a signature",
      };
    }

    try {
      const isValid = verifyMetadataSignature(metadata);
      return {
        hasSignature: true,
        isValid,
        publicKey: metadata.signature.publicKey,
        algorithm: metadata.signature.algorithm,
        signedAt: metadata.signature.signedAt,
        metadata,
      };
    } catch {
      return {
        hasSignature: true,
        isValid: false,
        publicKey: metadata.signature.publicKey,
        algorithm: metadata.signature.algorithm,
        signedAt: metadata.signature.signedAt,
        metadata,
        error: "Signature verification failed with an error",
      };
    }
  } catch (error) {
    return {
      hasSignature: false,
      isValid: false,
      error: error instanceof Error ? error.message : String(error),
    };
  }
}

// =============================================================================
// CLI Interface
// =============================================================================

export interface VerifyOptions {
  file: string;
  json?: boolean;
}

/**
 * Execute verify license command from CLI options
 */
export async function executeVerifyLicense(options: VerifyOptions): Promise<void> {
  const result = await verifyLicense(options.file);

  if (options.json) {
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  console.log("\n🔐 License Verification\n");
  console.log(`  File:         ${options.file}`);

  if (result.error) {
    console.log(`  Status:       ⚠️  ${result.error}`);
    console.log("");
    return;
  }

  if (result.hasLicense && result.isValid) {
    console.log(`  Status:       ✅ Licensed`);

    if (result.license) {
      console.log(`  Acquired:     ${result.license.acquiredAt}`);
      if (result.license.verification.transactionHash) {
        console.log(`  TX Hash:      ${result.license.verification.transactionHash}`);
      }
      if (result.license.validUntil) {
        console.log(`  Valid Until:  ${result.license.validUntil}`);
      }
      if (result.license.hardwareFingerprint) {
        console.log(`  Hardware:     ${result.license.hardwareFingerprint.slice(0, 16)}...`);
      }
    }
  } else {
    console.log(`  Status:       ❌ Not licensed`);
    console.log(`  Action:       Run the protected file to initiate payment`);
  }

  if (result.metadata) {
    const first = result.metadata.payments[0];
    if (first && first.protocol === "x402") {
      const p = first as PaymentX402;
      console.log("\n💳 Payment Required\n");
      console.log(`  Amount:       ${formatAmount(p.amount)} USDC`);
      console.log(`  Network:      ${p.network}`);
      console.log(`  Pay To:       ${p.payTo}`);
    } else if (first && first.protocol === "mpp") {
      const p = first as PaymentMpp;
      console.log("\n💳 Payment Required\n");
      console.log(`  Amount:       ${p.amount} ${p.currency.toUpperCase()}`);
      console.log(`  Provider:     Stripe MPP (${p.stripeProfile})`);
    }
  }

  console.log("");
}

/**
 * Execute verify signature command from CLI options
 */
export async function executeVerifySignature(options: VerifyOptions): Promise<void> {
  const result = await verifySignature(options.file);

  if (options.json) {
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  console.log("\n🔏 Signature Verification\n");
  console.log(`  File:         ${options.file}`);

  if (result.error && !result.hasSignature) {
    console.log(`  Status:       ⚠️  ${result.error}`);
    console.log("");
    return;
  }

  if (result.hasSignature) {
    console.log(`  Algorithm:    ${result.algorithm}`);
    console.log(`  Public Key:   ${result.publicKey!.slice(0, 16)}...`);
    console.log(`  Signed At:    ${result.signedAt}`);
    console.log(`  Status:       ${result.isValid ? "✅ Valid signature" : "❌ Invalid signature"}`);
    if (result.error) {
      console.log(`  Detail:       ${result.error}`);
    }
  } else {
    console.log(`  Status:       ⚠️  No signature found`);
  }

  console.log("");
}

/**
 * Execute verify command (both license + signature) from CLI options
 */
export async function executeVerify(options: VerifyOptions): Promise<void> {
  await executeVerifyLicense(options);
  await executeVerifySignature(options);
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
