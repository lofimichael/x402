/**
 * Generate crypto test vectors for cross-language compatibility testing.
 *
 * Run with: npx tsx scripts/generate-crypto-vectors.ts
 */

import {
  deriveEncryptionKey,
  deriveCacheKey,
  encrypt,
  decrypt,
  hash,
  bytesToHex,
  hexToBytes
} from "../src/crypto.js";

interface KeyDerivationVector {
  name: string;
  transactionHash: string;
  fileHash: string;
  expectedKey: string;
}

interface CacheKeyVector {
  name: string;
  hardwareFingerprint: string;
  fileHash: string;
  expectedKey: string;
}

interface EncryptionVector {
  name: string;
  plaintextHex: string;
  keyHex: string;
  nonceHex: string;
  aadHex: string;
  expectedCiphertextHex: string;
}

interface HashVector {
  name: string;
  inputHex: string;
  expectedHashHex: string;
}

interface CryptoVectors {
  description: string;
  version: string;
  keyDerivation: KeyDerivationVector[];
  cacheKeyDerivation: CacheKeyVector[];
  encryption: EncryptionVector[];
  hashing: HashVector[];
}

// Generate key derivation vectors
const keyDerivationVectors: KeyDerivationVector[] = [
  {
    name: "standard case",
    transactionHash: "0x" + "ab".repeat(32),
    fileHash: "cd".repeat(32),
  },
  {
    name: "all zeros",
    transactionHash: "0x" + "00".repeat(32),
    fileHash: "00".repeat(32),
  },
  {
    name: "all ones",
    transactionHash: "0x" + "ff".repeat(32),
    fileHash: "ff".repeat(32),
  },
  {
    name: "mixed pattern",
    transactionHash: "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
    fileHash: "fedcba0987654321fedcba0987654321fedcba0987654321fedcba0987654321",
  },
  {
    name: "real-world example",
    transactionHash: "0x742d35cc6634c0532925a3b844bc454e4438f44e61a82d6f1c8c5a9b4d5e6f70",
    fileHash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  },
].map(v => ({
  ...v,
  expectedKey: bytesToHex(deriveEncryptionKey(v.transactionHash, v.fileHash)),
}));

// Generate cache key derivation vectors
const cacheKeyVectors: CacheKeyVector[] = [
  {
    name: "standard fingerprint",
    hardwareFingerprint: "abc123def456",
    fileHash: "cd".repeat(32),
  },
  {
    name: "long fingerprint",
    hardwareFingerprint: "a".repeat(128),
    fileHash: "ab".repeat(32),
  },
  {
    name: "sha256 fingerprint",
    hardwareFingerprint: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    fileHash: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  },
].map(v => ({
  ...v,
  expectedKey: bytesToHex(deriveCacheKey(v.hardwareFingerprint, v.fileHash)),
}));

// Generate encryption vectors
const encryptionVectors: EncryptionVector[] = [];

// Test case 1: Small payload
{
  const plaintext = new TextEncoder().encode("Hello, x402!");
  const key = hexToBytes("00".repeat(32));
  const nonce = hexToBytes("00".repeat(12));
  const aad = new TextEncoder().encode("test-aad");
  const ciphertext = encrypt(plaintext, key, nonce, aad);

  encryptionVectors.push({
    name: "small payload with AAD",
    plaintextHex: bytesToHex(plaintext),
    keyHex: bytesToHex(key),
    nonceHex: bytesToHex(nonce),
    aadHex: bytesToHex(aad),
    expectedCiphertextHex: bytesToHex(ciphertext),
  });
}

// Test case 2: Empty payload
{
  const plaintext = new Uint8Array(0);
  const key = hexToBytes("01".repeat(32));
  const nonce = hexToBytes("02".repeat(12));
  const aad = new Uint8Array(0);
  const ciphertext = encrypt(plaintext, key, nonce, aad);

  encryptionVectors.push({
    name: "empty payload",
    plaintextHex: "",
    keyHex: bytesToHex(key),
    nonceHex: bytesToHex(nonce),
    aadHex: "",
    expectedCiphertextHex: bytesToHex(ciphertext),
  });
}

// Test case 3: Binary payload
{
  const plaintext = new Uint8Array([0x00, 0x01, 0x02, 0xff, 0xfe, 0xfd]);
  const key = hexToBytes("1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef");
  const nonce = hexToBytes("fedcba9876543210fedcba98");
  const aad = new TextEncoder().encode('{"version":1}');
  const ciphertext = encrypt(plaintext, key, nonce, aad);

  encryptionVectors.push({
    name: "binary payload with JSON AAD",
    plaintextHex: bytesToHex(plaintext),
    keyHex: bytesToHex(key),
    nonceHex: bytesToHex(nonce),
    aadHex: bytesToHex(aad),
    expectedCiphertextHex: bytesToHex(ciphertext),
  });
}

// Test case 4: Larger payload (1KB)
{
  const plaintext = new Uint8Array(1024).fill(0xAB);
  const key = hexToBytes("ff".repeat(32));
  const nonce = hexToBytes("123456789abcdef012345678");
  const aad = new TextEncoder().encode("x402-protect-metadata");
  const ciphertext = encrypt(plaintext, key, nonce, aad);

  encryptionVectors.push({
    name: "1KB payload",
    plaintextHex: bytesToHex(plaintext),
    keyHex: bytesToHex(key),
    nonceHex: bytesToHex(nonce),
    aadHex: bytesToHex(aad),
    expectedCiphertextHex: bytesToHex(ciphertext),
  });
}

// Generate hashing vectors
const hashingVectors: HashVector[] = [
  { name: "empty input", inputHex: "" },
  { name: "hello", inputHex: bytesToHex(new TextEncoder().encode("hello")) },
  { name: "single byte", inputHex: "00" },
  { name: "256 bytes", inputHex: "ab".repeat(128) },
].map(v => ({
  ...v,
  expectedHashHex: bytesToHex(hash(hexToBytes(v.inputHex))),
}));

// Assemble final vectors
const vectors: CryptoVectors = {
  description: "x402 crypto test vectors for TypeScript <-> Rust compatibility",
  version: "1.0.0",
  keyDerivation: keyDerivationVectors,
  cacheKeyDerivation: cacheKeyVectors,
  encryption: encryptionVectors,
  hashing: hashingVectors,
};

// Output JSON
console.log(JSON.stringify(vectors, null, 2));
