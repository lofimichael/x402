/**
 * Mock Facilitator for Testing
 *
 * Provides a configurable mock fetch implementation for testing
 * payment verification and settlement flows without network calls.
 */

import type {
  VerificationResponse,
  SettlementResponse,
  PaymentRequirements,
  HexString,
} from "../../src/types.js";

// =============================================================================
// Mock Response Types
// =============================================================================

export interface MockVerifyResponse extends VerificationResponse {
  // Allow any additional properties for testing
  [key: string]: unknown;
}

export interface MockSettleResponse extends SettlementResponse {
  [key: string]: unknown;
}

export type MockResponseHandler<T> = (
  url: string,
  body: { payload: string; requirements: PaymentRequirements }
) => T | Promise<T>;

// =============================================================================
// Mock Facilitator Class
// =============================================================================

export class MockFacilitator {
  private verifyResponse: MockVerifyResponse | MockResponseHandler<MockVerifyResponse>;
  private settleResponse: MockSettleResponse | MockResponseHandler<MockSettleResponse>;
  private errorResponse: { status: number; body: string } | null = null;
  private networkError: Error | null = null;
  private requestLog: Array<{ url: string; body: unknown }> = [];
  private delay = 0;

  constructor() {
    // Default successful responses
    this.verifyResponse = {
      valid: true,
      transactionHash: "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef" as HexString,
      blockNumber: 12345n,
      settledAt: new Date().toISOString(),
    };

    this.settleResponse = {
      success: true,
      transactionHash: "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef" as HexString,
      blockNumber: 12345n,
      gasUsed: 21000n,
    };
  }

  /**
   * Set the response for /verify endpoint
   */
  setVerifyResponse(response: MockVerifyResponse | MockResponseHandler<MockVerifyResponse>): this {
    this.verifyResponse = response;
    return this;
  }

  /**
   * Set the response for /settle endpoint
   */
  setSettleResponse(response: MockSettleResponse | MockResponseHandler<MockSettleResponse>): this {
    this.settleResponse = response;
    return this;
  }

  /**
   * Configure to return an HTTP error response
   */
  setErrorResponse(status: number, body: string): this {
    this.errorResponse = { status, body };
    return this;
  }

  /**
   * Clear any error response
   */
  clearError(): this {
    this.errorResponse = null;
    this.networkError = null;
    return this;
  }

  /**
   * Configure to throw a network error
   */
  setNetworkError(error: Error): this {
    this.networkError = error;
    return this;
  }

  /**
   * Set artificial delay (ms) before responding
   */
  setDelay(ms: number): this {
    this.delay = ms;
    return this;
  }

  /**
   * Get log of all requests made
   */
  getRequestLog(): Array<{ url: string; body: unknown }> {
    return [...this.requestLog];
  }

  /**
   * Clear request log
   */
  clearRequestLog(): this {
    this.requestLog = [];
    return this;
  }

  /**
   * Get last request
   */
  getLastRequest(): { url: string; body: unknown } | undefined {
    return this.requestLog[this.requestLog.length - 1];
  }

  /**
   * Reset to default state
   */
  reset(): this {
    this.verifyResponse = {
      valid: true,
      transactionHash: "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef" as HexString,
      blockNumber: 12345n,
      settledAt: new Date().toISOString(),
    };

    this.settleResponse = {
      success: true,
      transactionHash: "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef" as HexString,
      blockNumber: 12345n,
      gasUsed: 21000n,
    };

    this.errorResponse = null;
    this.networkError = null;
    this.delay = 0;
    this.requestLog = [];

    return this;
  }

  /**
   * Create a mock fetch function
   */
  createMockFetch(): typeof fetch {
    return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const url = typeof input === "string" ? input : input.toString();
      const body = init?.body ? JSON.parse(init.body as string) : {};

      // Log the request
      this.requestLog.push({ url, body });

      // Simulate delay
      if (this.delay > 0) {
        await new Promise((resolve) => setTimeout(resolve, this.delay));
      }

      // Handle network error
      if (this.networkError) {
        throw this.networkError;
      }

      // Handle HTTP error
      if (this.errorResponse) {
        return new Response(this.errorResponse.body, {
          status: this.errorResponse.status,
          statusText: "Error",
        });
      }

      // Handle /verify endpoint
      if (url.endsWith("/verify")) {
        const response =
          typeof this.verifyResponse === "function"
            ? await this.verifyResponse(url, body)
            : this.verifyResponse;

        return new Response(
          JSON.stringify(response, (_, v) => (typeof v === "bigint" ? v.toString() : v)),
          {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }
        );
      }

      // Handle /settle endpoint
      if (url.endsWith("/settle")) {
        const response =
          typeof this.settleResponse === "function"
            ? await this.settleResponse(url, body)
            : this.settleResponse;

        return new Response(
          JSON.stringify(response, (_, v) => (typeof v === "bigint" ? v.toString() : v)),
          {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }
        );
      }

      // Unknown endpoint
      return new Response("Not found", { status: 404 });
    };
  }
}

// =============================================================================
// Test Fixtures
// =============================================================================

export const MOCK_TX_HASH: HexString =
  "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";

export const MOCK_BLOCK_NUMBER = 12345n;

export function createMockVerifyResponse(
  overrides: Partial<MockVerifyResponse> = {}
): MockVerifyResponse {
  return {
    valid: true,
    transactionHash: MOCK_TX_HASH,
    blockNumber: MOCK_BLOCK_NUMBER,
    settledAt: new Date().toISOString(),
    ...overrides,
  };
}

export function createMockSettleResponse(
  overrides: Partial<MockSettleResponse> = {}
): MockSettleResponse {
  return {
    success: true,
    transactionHash: MOCK_TX_HASH,
    blockNumber: MOCK_BLOCK_NUMBER,
    gasUsed: 21000n,
    ...overrides,
  };
}

export function createMockPaymentRequirements(
  overrides: Partial<PaymentRequirements> = {}
): PaymentRequirements {
  return {
    scheme: "exact",
    network: "base-sepolia",
    maxAmountRequired: "1000000",
    asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e" as HexString,
    payTo: "0x1234567890123456789012345678901234567890" as HexString,
    resource: "x402-test-resource",
    description: "Test payment",
    maxTimeoutSeconds: 600,
    ...overrides,
  };
}
