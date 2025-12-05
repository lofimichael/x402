/**
 * x402-protect Core Types
 *
 * Types for x402 payment protocol and executable protection metadata.
 */

// =============================================================================
// x402 Protocol Types
// =============================================================================

/** Supported blockchain networks */
export type Network = "base" | "base-sepolia" | "ethereum" | "ethereum-sepolia";

/** Payment scheme types */
export type PaymentScheme = "exact";

/** Well-known stablecoin contract addresses */
export const USDC_ADDRESSES: Record<Network, `0x${string}`> = {
  base: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  "base-sepolia": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
  ethereum: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
  "ethereum-sepolia": "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238",
} as const;

/** Coinbase CDP Facilitator endpoints */
export const FACILITATOR_URLS: Record<Network, string> = {
  base: "https://x402.org/facilitator",
  "base-sepolia": "https://x402.org/facilitator",
  ethereum: "https://x402.org/facilitator",
  "ethereum-sepolia": "https://x402.org/facilitator",
} as const;

/**
 * Payment requirements returned in HTTP 402 response.
 * Defines what payment is needed to access a resource.
 */
export interface PaymentRequirements {
  /** Payment scheme (currently only "exact" is supported) */
  scheme: PaymentScheme;

  /** Blockchain network for payment */
  network: Network;

  /** Maximum amount required in smallest units (e.g., 6 decimals for USDC) */
  maxAmountRequired: string;

  /** Token contract address */
  asset: `0x${string}`;

  /** Recipient wallet address */
  payTo: `0x${string}`;

  /** Resource identifier (unique per protected file) */
  resource: string;

  /** Human-readable description */
  description: string;

  /** Maximum time in seconds for payment to be valid */
  maxTimeoutSeconds: number;

  /** Optional: extra data for the payment */
  extra?: Record<string, unknown>;
}

/**
 * EIP-712 typed data for TransferWithAuthorization (EIP-3009)
 */
export interface TransferAuthorization {
  /** Token owner address */
  from: `0x${string}`;

  /** Recipient address */
  to: `0x${string}`;

  /** Amount in smallest units */
  value: bigint;

  /** Unix timestamp after which the authorization is valid */
  validAfter: bigint;

  /** Unix timestamp before which the authorization is valid */
  validBefore: bigint;

  /** Unique nonce to prevent replay */
  nonce: `0x${string}`;
}

/**
 * Signed payment payload sent in X-PAYMENT header
 */
export interface PaymentPayload {
  /** x402 specification version */
  x402Version: 1;

  /** Payment scheme used */
  scheme: PaymentScheme;

  /** Network the payment is on */
  network: Network;

  /** The authorization payload */
  payload: {
    /** EIP-3009 authorization parameters */
    authorization: TransferAuthorization;

    /** EIP-712 signature (r, s, v concatenated) */
    signature: `0x${string}`;
  };
}

/**
 * Response from facilitator verification endpoint
 */
export interface VerificationResponse {
  /** Whether the payment is valid */
  valid: boolean;

  /** Error message if invalid */
  error?: string;

  /** Transaction hash if settled */
  transactionHash?: `0x${string}`;

  /** Block number of settlement */
  blockNumber?: bigint;

  /** Settlement timestamp */
  settledAt?: string;
}

/**
 * Response from facilitator settlement endpoint
 */
export interface SettlementResponse {
  /** Whether settlement was successful */
  success: boolean;

  /** Transaction hash */
  transactionHash: `0x${string}`;

  /** Block number */
  blockNumber: bigint;

  /** Gas used */
  gasUsed: bigint;
}

// =============================================================================
// Protection Metadata Types
// =============================================================================

/** Supported executable formats */
export type ExecutableFormat = "pe" | "elf" | "macho";

/** Protection metadata version */
export const PROTECTION_VERSION = 1 as const;

/** Magic bytes to identify x402-protected files */
export const X402_MAGIC = new Uint8Array([0x78, 0x34, 0x30, 0x32]); // "x402"

/**
 * Metadata embedded in protected executables.
 * This is stored in a dedicated section and read by the loader stub.
 */
export interface ProtectionMetadata {
  /** Metadata version */
  version: typeof PROTECTION_VERSION;

  /** Magic identifier */
  magic: Uint8Array;

  /** x402 payment requirements */
  requirements: PaymentRequirements;

  /** Facilitator URL for verification */
  facilitator: string;

  /** Original file SHA-256 hash (hex) */
  originalHash: string;

  /** Original entry point offset */
  originalEntryPoint: number;

  /** Encrypted payload offset in file */
  encryptedPayloadOffset: number;

  /** Encrypted payload size in bytes */
  encryptedPayloadSize: number;

  /** AES-GCM nonce (12 bytes, hex) */
  nonce: string;

  /** Original executable format */
  format: ExecutableFormat;

  /** Creation timestamp (ISO 8601) */
  createdAt: string;

  /** Optional: hardware binding fingerprint */
  hardwareFingerprint?: string;
}

/**
 * Cached license stored on disk after successful payment
 */
export interface CachedLicense {
  /** File hash this license is for */
  fileHash: string;

  /** Verification response from facilitator */
  verification: VerificationResponse;

  /** Encrypted decryption key (encrypted with machine-specific key) */
  encryptedKey: string;

  /** Timestamp when license was acquired */
  acquiredAt: string;

  /** Optional: hardware fingerprint at time of acquisition */
  hardwareFingerprint?: string;

  /** License validity (for time-limited licenses) */
  validUntil?: string;
}

// =============================================================================
// CLI Configuration Types
// =============================================================================

/**
 * Configuration for the protect command
 */
export interface ProtectConfig {
  /** Input executable path */
  input: string;

  /** Output protected executable path */
  output: string;

  /** Payment recipient wallet address */
  payTo: `0x${string}`;

  /** Price in human-readable format (e.g., "9.99") */
  price: string;

  /** Currency (currently only USDC) */
  currency: "USDC";

  /** Blockchain network */
  network: Network;

  /** Optional: custom facilitator URL */
  facilitator?: string;

  /** Optional: human-readable description */
  description?: string;

  /** Optional: enable hardware binding */
  hardwareBind?: boolean;
}

/**
 * Result of protection operation
 */
export interface ProtectResult {
  /** Whether protection succeeded */
  success: boolean;

  /** Output file path */
  outputPath: string;

  /** Original file hash */
  originalHash: string;

  /** Protected file hash */
  protectedHash: string;

  /** Protection metadata */
  metadata: ProtectionMetadata;

  /** Error message if failed */
  error?: string;
}

// =============================================================================
// Binary Parsing Types
// =============================================================================

/**
 * Parsed executable information
 */
export interface ParsedExecutable {
  /** Detected format */
  format: ExecutableFormat;

  /** Entry point address/offset */
  entryPoint: number;

  /** Architecture (e.g., "x64", "arm64") */
  architecture: string;

  /** Sections/segments in the executable */
  sections: ExecutableSection[];

  /** Raw file buffer */
  buffer: Uint8Array;

  /** Additional format-specific data */
  formatData: PEData | ELFData | MachOData;
}

/**
 * Generic section information
 */
export interface ExecutableSection {
  /** Section name */
  name: string;

  /** Virtual address */
  virtualAddress: number;

  /** Size in memory */
  virtualSize: number;

  /** File offset */
  fileOffset: number;

  /** Size on disk */
  fileSize: number;

  /** Section flags/characteristics */
  flags: number;
}

/**
 * PE-specific data
 */
export interface PEData {
  /** DOS header */
  dosHeader: {
    e_magic: number;
    e_lfanew: number;
  };

  /** PE signature offset */
  peOffset: number;

  /** Machine type */
  machine: number;

  /** Number of sections */
  numberOfSections: number;

  /** Size of optional header */
  sizeOfOptionalHeader: number;

  /** Image base address */
  imageBase: bigint;

  /** Section alignment */
  sectionAlignment: number;

  /** File alignment */
  fileAlignment: number;

  /** Checksum */
  checksum: number;
}

/**
 * ELF-specific data
 */
export interface ELFData {
  /** ELF class (32 or 64 bit) */
  elfClass: 32 | 64;

  /** Data encoding (little/big endian) */
  dataEncoding: "little" | "big";

  /** ELF type (executable, shared object, etc.) */
  type: number;

  /** Machine architecture */
  machine: number;

  /** Program header offset */
  phoff: bigint;

  /** Section header offset */
  shoff: bigint;

  /** Number of program headers */
  phnum: number;

  /** Number of section headers */
  shnum: number;
}

/**
 * Mach-O specific data
 */
export interface MachOData {
  /** Magic number (32 or 64 bit) */
  magic: number;

  /** CPU type */
  cpuType: number;

  /** CPU subtype */
  cpuSubtype: number;

  /** File type */
  fileType: number;

  /** Number of load commands */
  ncmds: number;

  /** Size of load commands */
  sizeofcmds: number;

  /** Flags */
  flags: number;
}

// =============================================================================
// Utility Types
// =============================================================================

/** Result type for operations that can fail */
export type Result<T, E = Error> =
  | { success: true; data: T }
  | { success: false; error: E };

/** Async result type */
export type AsyncResult<T, E = Error> = Promise<Result<T, E>>;

/** Hex string type */
export type HexString = `0x${string}`;
