/**
 * x402-sign Cryptographic Utilities
 *
 * Handles encryption, decryption, key derivation, and hashing
 * for executable protection.
 */

import { sha256 } from "@noble/hashes/sha256";
import { hkdf } from "@noble/hashes/hkdf";
import { gcm } from "@noble/ciphers/aes";
import { randomBytes } from "@noble/ciphers/webcrypto/utils";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";
import type { ProtectionMetadata, HexString } from "./types.js";

// =============================================================================
// Constants
// =============================================================================

/** AES-256-GCM key size in bytes */
const KEY_SIZE = 32;

/** AES-GCM nonce size in bytes */
const NONCE_SIZE = 12;

/** AES-GCM tag size in bytes */
const TAG_SIZE = 16;

/** HKDF info string for protection keys */
const HKDF_INFO = "x402-sign-v1";

/** HKDF salt prefix */
const HKDF_SALT_PREFIX = "x402-salt-";

// =============================================================================
// Hashing
// =============================================================================

/**
 * Compute SHA-256 hash of data
 */
export function hash(data: Uint8Array): Uint8Array {
  return sha256(data);
}

/**
 * Compute SHA-256 hash and return as hex string
 */
export function hashHex(data: Uint8Array): string {
  return bytesToHex(sha256(data));
}

/**
 * Compute file hash for protection metadata
 */
export function computeFileHash(fileData: Uint8Array): string {
  return hashHex(fileData);
}

// =============================================================================
// Key Derivation
// =============================================================================

/**
 * Derive encryption key from transaction hash and file hash.
 *
 * This creates a unique key per file that can only be derived
 * by knowing both the blockchain transaction and the file identity.
 *
 * @param transactionHash - The blockchain transaction hash from settlement
 * @param fileHash - SHA-256 hash of the original file
 * @returns 256-bit encryption key
 */
export function deriveEncryptionKey(
  transactionHash: HexString,
  fileHash: string
): Uint8Array {
  const ikm = hexToBytes(transactionHash.slice(2)); // Remove 0x prefix
  const salt = new TextEncoder().encode(HKDF_SALT_PREFIX + fileHash);
  const info = new TextEncoder().encode(HKDF_INFO);

  return hkdf(sha256, ikm, salt, info, KEY_SIZE);
}

/**
 * Derive key for license cache encryption (machine-specific).
 *
 * Uses hardware fingerprint as part of the derivation to bind
 * cached licenses to specific machines.
 *
 * @param hardwareFingerprint - Machine-specific identifier
 * @param fileHash - File this license is for
 * @returns 256-bit key for encrypting cached license data
 */
export function deriveCacheKey(
  hardwareFingerprint: string,
  fileHash: string
): Uint8Array {
  const ikm = new TextEncoder().encode(hardwareFingerprint);
  const salt = new TextEncoder().encode("x402-cache-" + fileHash);
  const info = new TextEncoder().encode("x402-cache-v1");

  return hkdf(sha256, ikm, salt, info, KEY_SIZE);
}

/**
 * Derive a deterministic nonce from file hash.
 * Used when we need reproducible encryption for the same file.
 *
 * @param fileHash - File hash
 * @param purpose - Purpose string for domain separation
 * @returns 96-bit nonce
 */
export function deriveNonce(fileHash: string, purpose: string): Uint8Array {
  const input = new TextEncoder().encode(fileHash + purpose);
  const fullHash = sha256(input);
  return fullHash.slice(0, NONCE_SIZE);
}

// =============================================================================
// Encryption / Decryption
// =============================================================================

/**
 * Encrypt data using AES-256-GCM.
 *
 * @param plaintext - Data to encrypt
 * @param key - 256-bit encryption key
 * @param nonce - 96-bit nonce (must be unique per key)
 * @param aad - Additional authenticated data (not encrypted, but authenticated)
 * @returns Ciphertext with authentication tag appended
 */
export function encrypt(
  plaintext: Uint8Array,
  key: Uint8Array,
  nonce: Uint8Array,
  aad?: Uint8Array
): Uint8Array {
  if (key.length !== KEY_SIZE) {
    throw new Error(`Invalid key size: expected ${KEY_SIZE}, got ${key.length}`);
  }
  if (nonce.length !== NONCE_SIZE) {
    throw new Error(`Invalid nonce size: expected ${NONCE_SIZE}, got ${nonce.length}`);
  }

  const cipher = gcm(key, nonce, aad);
  return cipher.encrypt(plaintext);
}

/**
 * Decrypt data using AES-256-GCM.
 *
 * @param ciphertext - Encrypted data with authentication tag
 * @param key - 256-bit encryption key
 * @param nonce - 96-bit nonce used during encryption
 * @param aad - Additional authenticated data (must match encryption)
 * @returns Decrypted plaintext
 * @throws Error if authentication fails
 */
export function decrypt(
  ciphertext: Uint8Array,
  key: Uint8Array,
  nonce: Uint8Array,
  aad?: Uint8Array
): Uint8Array {
  if (key.length !== KEY_SIZE) {
    throw new Error(`Invalid key size: expected ${KEY_SIZE}, got ${key.length}`);
  }
  if (nonce.length !== NONCE_SIZE) {
    throw new Error(`Invalid nonce size: expected ${NONCE_SIZE}, got ${nonce.length}`);
  }

  const cipher = gcm(key, nonce, aad);
  return cipher.decrypt(ciphertext);
}

/**
 * Build AAD (Additional Authenticated Data) from v2 metadata.
 * AAD binds the ciphertext to the metadata identity without including
 * mutable fields like payments or signature.
 */
export function buildAAD(
  metadata: Pick<ProtectionMetadata, "version" | "resource" | "originalHash">
): Uint8Array {
  return new TextEncoder().encode(JSON.stringify({
    version: metadata.version,
    resource: metadata.resource,
    originalHash: metadata.originalHash,
  }));
}

/**
 * Encrypt executable payload for protection.
 *
 * @param payload - Original executable bytes
 * @param key - Encryption key (derived from payment proof)
 * @param metadata - Protection metadata (used as AAD)
 * @returns Object with encrypted payload and nonce
 */
export function encryptPayload(
  payload: Uint8Array,
  key: Uint8Array,
  metadata: Pick<ProtectionMetadata, "version" | "resource" | "originalHash">
): { encrypted: Uint8Array; nonce: string } {
  // Generate random nonce
  const nonce = randomBytes(NONCE_SIZE);

  const aad = buildAAD(metadata);
  const encrypted = encrypt(payload, key, nonce, aad);

  return {
    encrypted,
    nonce: bytesToHex(nonce),
  };
}

/**
 * Decrypt executable payload.
 *
 * @param encrypted - Encrypted payload
 * @param key - Decryption key
 * @param metadata - Protection metadata (contains nonce, used as AAD)
 * @returns Decrypted original executable bytes
 */
export function decryptPayload(
  encrypted: Uint8Array,
  key: Uint8Array,
  metadata: ProtectionMetadata
): Uint8Array {
  const nonce = hexToBytes(metadata.nonce);
  const aad = buildAAD(metadata);
  return decrypt(encrypted, key, nonce, aad);
}

// =============================================================================
// Random Generation
// =============================================================================

/**
 * Generate cryptographically secure random bytes
 */
export function generateRandomBytes(length: number): Uint8Array {
  return randomBytes(length);
}

/**
 * Generate random hex string
 */
export function generateRandomHex(byteLength: number): string {
  return bytesToHex(randomBytes(byteLength));
}

/**
 * Generate a unique resource ID for a protected file
 */
export function generateResourceId(): string {
  return "x402-" + generateRandomHex(16);
}

/**
 * Generate a nonce for EIP-3009 authorization
 */
export function generateAuthorizationNonce(): HexString {
  return `0x${generateRandomHex(32)}`;
}

// =============================================================================
// Hardware Fingerprinting
// =============================================================================

/**
 * Generate a hardware fingerprint for the current machine.
 *
 * This is a placeholder implementation. In production, this would
 * collect actual hardware identifiers (CPU ID, MAC address, disk serial).
 *
 * The Rust loader stub will have a more robust implementation.
 */
export async function generateHardwareFingerprint(): Promise<string> {
  // In Node.js environment, we can collect some system info
  // This is a simplified version - the Rust stub will be more thorough
  const os = await import("os");

  const components = [
    os.platform(),
    os.arch(),
    os.cpus()[0]?.model ?? "unknown-cpu",
    os.hostname(),
    os.totalmem().toString(),
  ];

  return hashHex(new TextEncoder().encode(components.join("|")));
}

// =============================================================================
// Utility Exports
// =============================================================================

export { bytesToHex, hexToBytes } from "@noble/hashes/utils";

export const CRYPTO_CONSTANTS = {
  KEY_SIZE,
  NONCE_SIZE,
  TAG_SIZE,
  HKDF_INFO,
} as const;
