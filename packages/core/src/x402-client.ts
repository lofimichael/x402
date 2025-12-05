/**
 * x402 Client
 *
 * HTTP client for interacting with x402 facilitators.
 * Handles payment verification and settlement.
 */

import type {
  PaymentRequirements,
  PaymentPayload,
  VerificationResponse,
  SettlementResponse,
  Network,
  TransferAuthorization,
  HexString,
  AsyncResult,
} from "./types.js";
import { FACILITATOR_URLS, USDC_ADDRESSES } from "./types.js";

// =============================================================================
// Client Configuration
// =============================================================================

export interface X402ClientConfig {
  /** Facilitator base URL */
  facilitatorUrl?: string;

  /** Request timeout in milliseconds */
  timeout?: number;

  /** Custom fetch implementation (for testing) */
  fetch?: typeof fetch;
}

const DEFAULT_CONFIG: Required<X402ClientConfig> = {
  facilitatorUrl: FACILITATOR_URLS.base,
  timeout: 30000,
  fetch: globalThis.fetch,
};

// =============================================================================
// X402 Client Class
// =============================================================================

export class X402Client {
  private config: Required<X402ClientConfig>;

  constructor(config: X402ClientConfig = {}) {
    this.config = { ...DEFAULT_CONFIG, ...config };
  }

  /**
   * Get the facilitator URL for a network
   */
  getFacilitatorUrl(network: Network): string {
    return this.config.facilitatorUrl || FACILITATOR_URLS[network];
  }

  /**
   * Verify a payment payload with the facilitator.
   *
   * @param payload - The signed payment payload
   * @param requirements - The payment requirements to verify against
   * @returns Verification result
   */
  async verifyPayment(
    payload: PaymentPayload,
    requirements: PaymentRequirements
  ): AsyncResult<VerificationResponse> {
    const url = `${this.getFacilitatorUrl(requirements.network)}/verify`;

    try {
      const response = await this.config.fetch(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          payload: encodePayload(payload),
          requirements,
        }),
        signal: AbortSignal.timeout(this.config.timeout),
      });

      if (!response.ok) {
        const error = await response.text();
        return {
          success: false,
          error: new Error(`Verification failed: ${response.status} - ${error}`),
        };
      }

      const data = (await response.json()) as VerificationResponse;
      return { success: true, data };
    } catch (error) {
      return {
        success: false,
        error: error instanceof Error ? error : new Error(String(error)),
      };
    }
  }

  /**
   * Settle a verified payment (execute on-chain transfer).
   *
   * @param payload - The signed payment payload
   * @param requirements - The payment requirements
   * @returns Settlement result with transaction hash
   */
  async settlePayment(
    payload: PaymentPayload,
    requirements: PaymentRequirements
  ): AsyncResult<SettlementResponse> {
    const url = `${this.getFacilitatorUrl(requirements.network)}/settle`;

    try {
      const response = await this.config.fetch(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          payload: encodePayload(payload),
          requirements,
        }),
        signal: AbortSignal.timeout(this.config.timeout),
      });

      if (!response.ok) {
        const error = await response.text();
        return {
          success: false,
          error: new Error(`Settlement failed: ${response.status} - ${error}`),
        };
      }

      const data = (await response.json()) as SettlementResponse;
      return { success: true, data };
    } catch (error) {
      return {
        success: false,
        error: error instanceof Error ? error : new Error(String(error)),
      };
    }
  }

  /**
   * Combined verify and settle operation.
   *
   * @param payload - The signed payment payload
   * @param requirements - The payment requirements
   * @returns Verification response with transaction hash
   */
  async verifyAndSettle(
    payload: PaymentPayload,
    requirements: PaymentRequirements
  ): AsyncResult<VerificationResponse & { transactionHash: HexString }> {
    // First verify
    const verifyResult = await this.verifyPayment(payload, requirements);
    if (!verifyResult.success) {
      return verifyResult;
    }

    if (!verifyResult.data.valid) {
      return {
        success: false,
        error: new Error(verifyResult.data.error || "Payment verification failed"),
      };
    }

    // Then settle
    const settleResult = await this.settlePayment(payload, requirements);
    if (!settleResult.success) {
      return settleResult;
    }

    return {
      success: true,
      data: {
        ...verifyResult.data,
        transactionHash: settleResult.data.transactionHash,
        blockNumber: settleResult.data.blockNumber,
      },
    };
  }
}

// =============================================================================
// Payment Requirements Builder
// =============================================================================

export interface PaymentRequirementsOptions {
  /** Recipient wallet address */
  payTo: HexString;

  /** Amount in human-readable format (e.g., "9.99") */
  amount: string;

  /** Network for payment */
  network: Network;

  /** Resource identifier */
  resource: string;

  /** Human-readable description */
  description?: string;

  /** Timeout in seconds (default: 600 = 10 minutes) */
  timeoutSeconds?: number;
}

/**
 * Build payment requirements from options.
 *
 * @param options - Payment options
 * @returns Payment requirements object
 */
export function buildPaymentRequirements(
  options: PaymentRequirementsOptions
): PaymentRequirements {
  // Convert human-readable amount to USDC smallest units (6 decimals)
  const amountFloat = parseFloat(options.amount);
  if (isNaN(amountFloat) || amountFloat < 0) {
    throw new Error(`Invalid amount: ${options.amount}`);
  }
  const amountInUnits = BigInt(Math.round(amountFloat * 1_000_000));

  return {
    scheme: "exact",
    network: options.network,
    maxAmountRequired: amountInUnits.toString(),
    asset: USDC_ADDRESSES[options.network],
    payTo: options.payTo,
    resource: options.resource,
    description: options.description || `Payment for ${options.resource}`,
    maxTimeoutSeconds: options.timeoutSeconds ?? 600,
  };
}

/**
 * Format amount from smallest units to human-readable
 */
export function formatAmount(amountInUnits: string, decimals = 6): string {
  const amount = BigInt(amountInUnits);
  const divisor = BigInt(10 ** decimals);
  const whole = amount / divisor;
  const fraction = amount % divisor;
  const fractionStr = fraction.toString().padStart(decimals, "0");
  return `${whole}.${fractionStr}`;
}

// =============================================================================
// Payload Encoding/Decoding
// =============================================================================

/**
 * Encode payment payload to base64 for X-PAYMENT header
 */
export function encodePayload(payload: PaymentPayload): string {
  const json = JSON.stringify(payload, (_, value) =>
    typeof value === "bigint" ? value.toString() : value
  );
  return btoa(json);
}

/**
 * Decode payment payload from base64 X-PAYMENT header
 */
export function decodePayload(encoded: string): PaymentPayload {
  const json = atob(encoded);
  return JSON.parse(json, (key, value) => {
    // Convert numeric strings back to bigint for specific fields
    if (
      typeof value === "string" &&
      /^\d+$/.test(value) &&
      ["value", "validAfter", "validBefore"].includes(key)
    ) {
      return BigInt(value);
    }
    return value;
  });
}

// =============================================================================
// EIP-712 Helpers
// =============================================================================

/**
 * EIP-712 domain for TransferWithAuthorization
 */
export interface EIP712Domain {
  name: string;
  version: string;
  chainId: bigint;
  verifyingContract: HexString;
}

/**
 * Get EIP-712 domain for USDC on a network
 */
export function getUSDCDomain(network: Network): EIP712Domain {
  const chainIds: Record<Network, bigint> = {
    base: 8453n,
    "base-sepolia": 84532n,
    ethereum: 1n,
    "ethereum-sepolia": 11155111n,
  };

  return {
    name: "USD Coin",
    version: "2",
    chainId: chainIds[network],
    verifyingContract: USDC_ADDRESSES[network],
  };
}

/**
 * EIP-712 type definitions for TransferWithAuthorization
 */
export const TRANSFER_WITH_AUTHORIZATION_TYPES = {
  TransferWithAuthorization: [
    { name: "from", type: "address" },
    { name: "to", type: "address" },
    { name: "value", type: "uint256" },
    { name: "validAfter", type: "uint256" },
    { name: "validBefore", type: "uint256" },
    { name: "nonce", type: "bytes32" },
  ],
} as const;

/**
 * Build transfer authorization message for signing
 */
export function buildTransferAuthorization(
  from: HexString,
  to: HexString,
  amount: string,
  nonce: HexString,
  validitySeconds = 600
): TransferAuthorization {
  const now = BigInt(Math.floor(Date.now() / 1000));

  return {
    from,
    to,
    value: BigInt(amount),
    validAfter: now - 60n, // Valid from 1 minute ago (clock skew buffer)
    validBefore: now + BigInt(validitySeconds),
    nonce,
  };
}

// =============================================================================
// Default Client Instance
// =============================================================================

/** Default x402 client instance */
export const defaultClient = new X402Client();

/**
 * Verify payment using default client
 */
export const verifyPayment = defaultClient.verifyPayment.bind(defaultClient);

/**
 * Settle payment using default client
 */
export const settlePayment = defaultClient.settlePayment.bind(defaultClient);
