/**
 * Ed25519 Signing for x402-sign
 *
 * Developer signing creates a cryptographic proof that metadata was produced
 * by the holder of a specific private key. Uses JCS (RFC 8785) for
 * deterministic JSON serialization before signing.
 */

import * as ed from "@noble/ed25519";
import { sha512 } from "@noble/hashes/sha512";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";
import type { ProtectionMetadata, SignatureMetadata } from "./types.js";

// ed25519 v3 requires sha512 to be set for sync operations
ed.hashes.sha512 = (...m: Uint8Array[]) => {
  const h = sha512.create();
  for (const msg of m) h.update(msg);
  return h.digest();
};

// =============================================================================
// Key Management
// =============================================================================

/**
 * Generate a new Ed25519 keypair.
 *
 * @returns Object with hex-encoded private key (64 chars) and public key (64 chars)
 */
export function generateKeypair(): { privateKey: string; publicKey: string } {
  const { secretKey, publicKey } = ed.keygen();
  return {
    privateKey: bytesToHex(secretKey),
    publicKey: bytesToHex(publicKey),
  };
}

/**
 * Derive public key from a private key.
 *
 * @param privateKeyHex - Hex-encoded private key (64 chars)
 * @returns Hex-encoded public key (64 chars)
 */
export function getPublicKey(privateKeyHex: string): string {
  return bytesToHex(ed.getPublicKey(hexToBytes(privateKeyHex)));
}

// =============================================================================
// JCS Canonicalization (RFC 8785)
// =============================================================================

/**
 * JCS-canonicalize a JSON value per RFC 8785.
 *
 * Rules:
 * - Object keys sorted lexicographically by UTF-16 code units
 * - No whitespace
 * - Numbers: shortest representation (no trailing zeros)
 * - Strings: minimal escaping
 * - null, true, false: literal
 */
export function jcsCanonicalize(value: unknown): string {
  if (value === null || value === undefined) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!isFinite(value)) throw new Error("JCS: non-finite numbers not allowed");
    return JSON.stringify(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return "[" + value.map(jcsCanonicalize).join(",") + "]";
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).sort();
    const entries = keys
      .filter((k) => obj[k] !== undefined)
      .map((k) => JSON.stringify(k) + ":" + jcsCanonicalize(obj[k]));
    return "{" + entries.join(",") + "}";
  }
  throw new Error(`JCS: unsupported type ${typeof value}`);
}

// =============================================================================
// Signing
// =============================================================================

/**
 * Prepare metadata for signing by removing the signature field
 * and JCS-canonicalizing.
 *
 * @param metadata - The full metadata object
 * @returns Canonical bytes to sign
 */
export function prepareForSigning(metadata: ProtectionMetadata): Uint8Array {
  // Clone and remove signature field
  const { signature: _, ...metadataWithoutSig } = metadata;
  const canonical = jcsCanonicalize(metadataWithoutSig);
  return new TextEncoder().encode(canonical);
}

/**
 * Sign protection metadata with an Ed25519 private key.
 *
 * @param metadata - The metadata to sign (signature field is excluded from signing)
 * @param privateKeyHex - Hex-encoded Ed25519 private key
 * @returns SignatureMetadata object to embed in the metadata
 */
export function signMetadata(
  metadata: ProtectionMetadata,
  privateKeyHex: string
): SignatureMetadata {
  const messageBytes = prepareForSigning(metadata);
  const privateKey = hexToBytes(privateKeyHex);
  const publicKey = ed.getPublicKey(privateKey);
  const signature = ed.sign(messageBytes, privateKey);

  return {
    algorithm: "ed25519",
    publicKey: bytesToHex(publicKey),
    signature: bytesToHex(signature),
    signedAt: new Date().toISOString(),
  };
}

/**
 * Verify an Ed25519 signature on protection metadata.
 *
 * @param metadata - The signed metadata (must include signature field)
 * @returns true if the signature is valid
 */
export function verifyMetadataSignature(metadata: ProtectionMetadata): boolean {
  if (!metadata.signature) return false;

  const messageBytes = prepareForSigning(metadata);
  const publicKey = hexToBytes(metadata.signature.publicKey);
  const signature = hexToBytes(metadata.signature.signature);

  return ed.verify(signature, messageBytes, publicKey);
}
