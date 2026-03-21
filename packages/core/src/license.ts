/**
 * License Management
 *
 * Handles caching and validation of x402 payment licenses.
 */

import * as fs from "fs/promises";
import { openSync, closeSync, unlinkSync, existsSync } from "fs";
import * as path from "path";
import * as os from "os";
import type {
  CachedLicense,
  ProtectionMetadata,
  VerificationResponse,
  HexString,
} from "./types.js";
import {
  deriveCacheKey,
  encrypt,
  decrypt,
  generateRandomBytes,
  generateHardwareFingerprint,
  bytesToHex,
  hexToBytes,
} from "./crypto.js";

// =============================================================================
// Constants
// =============================================================================

/** Base directory for license cache */
const LICENSE_CACHE_DIR = path.join(os.homedir(), ".x402-licenses");

/** License file name */
const LICENSE_FILE = "license.json";

/** Encrypted key file name */
const KEY_FILE = "key.enc";

/** Lock file name */
const LOCK_FILE = "cache.lock";

/** Lock acquisition timeout in ms */
const LOCK_TIMEOUT_MS = 5000;

/** Lock retry interval in ms */
const LOCK_RETRY_MS = 50;

// =============================================================================
// File Locking (advisory)
// =============================================================================

/**
 * Acquire an advisory file lock for a cache directory.
 * Uses O_CREAT | O_EXCL for atomic lock file creation.
 *
 * @param fileHash - Hash identifying the license cache
 * @returns Release function to call when done
 */
async function acquireLock(fileHash: string): Promise<() => void> {
  const cacheDir = await ensureCacheDir(fileHash);
  const lockPath = path.join(cacheDir, LOCK_FILE);
  const deadline = Date.now() + LOCK_TIMEOUT_MS;

  while (Date.now() < deadline) {
    try {
      // O_CREAT | O_EXCL: atomic create — fails if file exists
      const fd = openSync(lockPath, "wx");
      closeSync(fd);
      return () => {
        try { unlinkSync(lockPath); } catch { /* ignore */ }
      };
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException).code === "EEXIST") {
        // Check if lock is stale (older than 30 seconds)
        try {
          const stat = await fs.stat(lockPath);
          if (Date.now() - stat.mtimeMs > 30000) {
            try { unlinkSync(lockPath); } catch { /* ignore */ }
            continue;
          }
        } catch { /* stat failed, lock was removed */ continue; }

        await new Promise((r) => setTimeout(r, LOCK_RETRY_MS));
        continue;
      }
      throw err;
    }
  }

  throw new Error(`Failed to acquire license cache lock after ${LOCK_TIMEOUT_MS}ms`);
}

// =============================================================================
// License Cache Operations
// =============================================================================

/**
 * Get the cache directory for a specific file
 */
function getCacheDir(fileHash: string): string {
  return path.join(LICENSE_CACHE_DIR, fileHash);
}

/**
 * Ensure cache directory exists
 */
async function ensureCacheDir(fileHash: string): Promise<string> {
  const cacheDir = getCacheDir(fileHash);
  await fs.mkdir(cacheDir, { recursive: true });
  return cacheDir;
}

/**
 * Cache a license after successful payment.
 *
 * @param fileHash - Hash of the protected file
 * @param verification - Verification response from facilitator
 * @param decryptionKey - The key to decrypt the payload
 * @param hardwareFingerprint - Optional hardware fingerprint for binding
 * @param licensing - Optional licensing terms to enforce pay-per-run / subscription
 */
export async function cacheLicense(
  fileHash: string,
  verification: VerificationResponse,
  decryptionKey: Uint8Array,
  hardwareFingerprint?: string,
  licensing?: { model: string; maxRuns?: number | null; validDays?: number | null }
): Promise<void> {
  const release = await acquireLock(fileHash);
  try {
    const cacheDir = await ensureCacheDir(fileHash);

    // Get or generate hardware fingerprint
    const fingerprint = hardwareFingerprint || (await generateHardwareFingerprint());

    // Encrypt the decryption key with machine-specific key
    const cacheKey = deriveCacheKey(fingerprint, fileHash);
    const nonce = generateRandomBytes(12);
    const encryptedKey = encrypt(decryptionKey, cacheKey, nonce);

    // Build license object
    const license: CachedLicense = {
      fileHash,
      verification,
      encryptedKey: bytesToHex(nonce) + bytesToHex(encryptedKey),
      acquiredAt: new Date().toISOString(),
      hardwareFingerprint: fingerprint,
    };

    // Set validity based on licensing model
    if (licensing) {
      if (licensing.model === "subscription" && licensing.validDays != null) {
        const validUntil = new Date();
        validUntil.setDate(validUntil.getDate() + licensing.validDays);
        license.validUntil = validUntil.toISOString();
      }

      if (licensing.model === "pay-per-run" && licensing.maxRuns != null) {
        license.remainingRuns = licensing.maxRuns;
      }
    }

    // Write license file (with BigInt serialization)
    await fs.writeFile(
      path.join(cacheDir, LICENSE_FILE),
      JSON.stringify(license, (_, v) => (typeof v === "bigint" ? v.toString() : v), 2),
      "utf-8"
    );
  } finally {
    release();
  }
}

/**
 * Retrieve cached license for a file.
 *
 * @param fileHash - Hash of the protected file
 * @returns Cached license or null if not found
 */
export async function getCachedLicense(
  fileHash: string
): Promise<CachedLicense | null> {
  const licensePath = path.join(getCacheDir(fileHash), LICENSE_FILE);

  try {
    const content = await fs.readFile(licensePath, "utf-8");
    return JSON.parse(content) as CachedLicense;
  } catch {
    return null;
  }
}

/**
 * Get decryption key from cached license.
 *
 * @param license - The cached license
 * @returns Decryption key or null if invalid
 */
export async function getDecryptionKeyFromCache(
  license: CachedLicense
): Promise<Uint8Array | null> {
  try {
    // Verify hardware fingerprint matches (if present)
    if (license.hardwareFingerprint) {
      const currentFingerprint = await generateHardwareFingerprint();
      if (currentFingerprint !== license.hardwareFingerprint) {
        console.error("Hardware fingerprint mismatch - license not valid on this machine");
        return null;
      }
    }

    // Extract nonce and encrypted key
    const combined = hexToBytes(license.encryptedKey);
    const nonce = combined.slice(0, 12);
    const encryptedKey = combined.slice(12);

    // Derive cache key and decrypt
    const fingerprint = license.hardwareFingerprint || (await generateHardwareFingerprint());
    const cacheKey = deriveCacheKey(fingerprint, license.fileHash);

    return decrypt(encryptedKey, cacheKey, nonce);
  } catch (error) {
    console.error("Failed to retrieve decryption key from cache:", error);
    return null;
  }
}

/**
 * Validate that a cached license is still valid.
 *
 * @param license - The cached license to validate
 * @returns True if license is valid
 */
export function isLicenseValid(license: CachedLicense): boolean {
  // Check if time-limited license has expired
  if (license.validUntil) {
    const validUntil = new Date(license.validUntil);
    if (validUntil < new Date()) {
      return false;
    }
  }

  // Check if pay-per-run license has exhausted its runs
  if (license.remainingRuns != null && license.remainingRuns <= 0) {
    return false;
  }

  // Check verification was successful
  if (!license.verification.valid) {
    return false;
  }

  // Check transaction was settled
  if (!license.verification.transactionHash) {
    return false;
  }

  return true;
}

/**
 * Remove cached license for a file.
 *
 * @param fileHash - Hash of the protected file
 */
export async function removeCachedLicense(fileHash: string): Promise<void> {
  const cacheDir = getCacheDir(fileHash);

  try {
    await fs.rm(cacheDir, { recursive: true, force: true });
  } catch {
    // Ignore errors (directory might not exist)
  }
}

/**
 * List all cached licenses.
 *
 * @returns Array of file hashes with cached licenses
 */
export async function listCachedLicenses(): Promise<string[]> {
  try {
    const entries = await fs.readdir(LICENSE_CACHE_DIR, { withFileTypes: true });
    return entries.filter((e) => e.isDirectory()).map((e) => e.name);
  } catch {
    return [];
  }
}

// =============================================================================
// License Flow
// =============================================================================

/**
 * Check if a valid license exists for a protected file.
 *
 * @param metadata - Protection metadata from the file
 * @returns Object with license status and decryption key if valid
 */
export async function checkLicense(
  metadata: ProtectionMetadata
): Promise<{ valid: boolean; key?: Uint8Array; license?: CachedLicense }> {
  const release = await acquireLock(metadata.originalHash);
  try {
    const license = await getCachedLicense(metadata.originalHash);

    if (!license) {
      return { valid: false };
    }

    if (!isLicenseValid(license)) {
      // Remove invalid license
      await removeCachedLicense(metadata.originalHash);
      return { valid: false };
    }

    const key = await getDecryptionKeyFromCache(license);
    if (!key) {
      return { valid: false };
    }

    // Decrement remaining runs for pay-per-run licenses
    if (license.remainingRuns != null && license.remainingRuns > 0) {
      license.remainingRuns -= 1;

      // Write updated license back (under the existing lock)
      const cacheDir = getCacheDir(metadata.originalHash);
      await fs.writeFile(
        path.join(cacheDir, LICENSE_FILE),
        JSON.stringify(license, (_, v) => (typeof v === "bigint" ? v.toString() : v), 2),
        "utf-8"
      );
    }

    return { valid: true, key, license };
  } finally {
    release();
  }
}

/**
 * Store license after successful payment.
 *
 * @param metadata - Protection metadata
 * @param verification - Verification response
 * @param transactionHash - Settlement transaction hash
 */
export async function storeLicense(
  metadata: ProtectionMetadata,
  verification: VerificationResponse,
  transactionHash: HexString
): Promise<void> {
  const { deriveEncryptionKey } = await import("./crypto.js");

  // Derive the decryption key from transaction hash
  const decryptionKey = deriveEncryptionKey(transactionHash, metadata.originalHash);

  // Cache the license with licensing terms for enforcement
  await cacheLicense(
    metadata.originalHash,
    { ...verification, transactionHash },
    decryptionKey,
    metadata.hardwareFingerprint,
    metadata.licensing
  );
}

// =============================================================================
// Exports
// =============================================================================

export {
  LICENSE_CACHE_DIR,
  getCacheDir,
};
