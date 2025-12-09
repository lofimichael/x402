/**
 * X402 Client Unit Tests
 *
 * Tests for facilitator communication, payment verification,
 * settlement, and helper functions.
 */

import { describe, it, expect, beforeEach } from "vitest";
import {
  X402Client,
  buildPaymentRequirements,
  formatAmount,
  encodePayload,
  decodePayload,
  getUSDCDomain,
  buildTransferAuthorization,
  TRANSFER_WITH_AUTHORIZATION_TYPES,
} from "../../src/x402-client.js";
import { FACILITATOR_URLS, USDC_ADDRESSES } from "../../src/types.js";
import type { PaymentPayload, HexString } from "../../src/types.js";
import {
  MockFacilitator,
  createMockPaymentRequirements,
  createMockVerifyResponse,
  createMockSettleResponse,
  MOCK_TX_HASH,
} from "../mocks/mock-facilitator.js";

// =============================================================================
// Test Fixtures
// =============================================================================

function createTestPayload(): PaymentPayload {
  return {
    x402Version: 1,
    scheme: "exact",
    network: "base-sepolia",
    payload: {
      authorization: {
        from: "0xSender1234567890123456789012345678901234" as HexString,
        to: "0xRecipient234567890123456789012345678901" as HexString,
        value: 1000000n,
        validAfter: 1700000000n,
        validBefore: 1700001000n,
        nonce: "0xNonce00000000000000000000000000000000000000000000000000000000" as HexString,
      },
      signature: "0xSignature0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000" as HexString,
    },
  };
}

// =============================================================================
// X402Client Tests
// =============================================================================

describe("X402Client", () => {
  let mockFacilitator: MockFacilitator;
  let client: X402Client;

  beforeEach(() => {
    mockFacilitator = new MockFacilitator();
    client = new X402Client({
      facilitatorUrl: "https://mock.x402.org",
      fetch: mockFacilitator.createMockFetch(),
    });
  });

  describe("constructor", () => {
    it("uses default config when not provided", () => {
      const defaultClient = new X402Client();
      expect(defaultClient.getFacilitatorUrl("base")).toBe(FACILITATOR_URLS.base);
    });

    it("uses provided facilitator URL", () => {
      const customClient = new X402Client({
        facilitatorUrl: "https://custom.facilitator.com",
      });
      expect(customClient.getFacilitatorUrl("base")).toBe("https://custom.facilitator.com");
    });
  });

  describe("getFacilitatorUrl()", () => {
    it("returns configured URL", () => {
      expect(client.getFacilitatorUrl("base")).toBe("https://mock.x402.org");
    });
  });

  describe("verifyPayment()", () => {
    const payload = createTestPayload();
    const requirements = createMockPaymentRequirements();

    it("returns success for valid payment", async () => {
      mockFacilitator.setVerifyResponse(createMockVerifyResponse({ valid: true }));

      const result = await client.verifyPayment(payload, requirements);

      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.valid).toBe(true);
      }
    });

    it("returns verification failure details", async () => {
      mockFacilitator.setVerifyResponse(
        createMockVerifyResponse({
          valid: false,
          error: "Insufficient funds",
        })
      );

      const result = await client.verifyPayment(payload, requirements);

      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.valid).toBe(false);
        expect(result.data.error).toBe("Insufficient funds");
      }
    });

    it("handles HTTP error response", async () => {
      mockFacilitator.setErrorResponse(400, "Bad request");

      const result = await client.verifyPayment(payload, requirements);

      expect(result.success).toBe(false);
      if (!result.success) {
        expect(result.error.message).toContain("400");
      }
    });

    it("handles network error", async () => {
      mockFacilitator.setNetworkError(new Error("Network unreachable"));

      const result = await client.verifyPayment(payload, requirements);

      expect(result.success).toBe(false);
      if (!result.success) {
        expect(result.error.message).toBe("Network unreachable");
      }
    });

    it("sends correct request to /verify endpoint", async () => {
      await client.verifyPayment(payload, requirements);

      const lastRequest = mockFacilitator.getLastRequest();
      expect(lastRequest?.url).toBe("https://mock.x402.org/verify");
      expect(lastRequest?.body).toHaveProperty("payload");
      expect(lastRequest?.body).toHaveProperty("requirements");
    });

    it("encodes payload as base64", async () => {
      await client.verifyPayment(payload, requirements);

      const lastRequest = mockFacilitator.getLastRequest();
      const encodedPayload = (lastRequest?.body as { payload: string }).payload;

      // Should be valid base64
      expect(() => atob(encodedPayload)).not.toThrow();
    });
  });

  describe("settlePayment()", () => {
    const payload = createTestPayload();
    const requirements = createMockPaymentRequirements();

    it("returns success with transaction hash", async () => {
      mockFacilitator.setSettleResponse(
        createMockSettleResponse({
          success: true,
          transactionHash: MOCK_TX_HASH,
        })
      );

      const result = await client.settlePayment(payload, requirements);

      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.success).toBe(true);
        expect(result.data.transactionHash).toBe(MOCK_TX_HASH);
      }
    });

    it("handles settlement failure", async () => {
      mockFacilitator.setErrorResponse(500, "Settlement failed");

      const result = await client.settlePayment(payload, requirements);

      expect(result.success).toBe(false);
      if (!result.success) {
        expect(result.error.message).toContain("500");
      }
    });

    it("sends correct request to /settle endpoint", async () => {
      await client.settlePayment(payload, requirements);

      const lastRequest = mockFacilitator.getLastRequest();
      expect(lastRequest?.url).toBe("https://mock.x402.org/settle");
    });
  });

  describe("verifyAndSettle()", () => {
    const payload = createTestPayload();
    const requirements = createMockPaymentRequirements();

    it("returns combined result on success", async () => {
      mockFacilitator.setVerifyResponse(createMockVerifyResponse({ valid: true }));
      mockFacilitator.setSettleResponse(createMockSettleResponse({ success: true }));

      const result = await client.verifyAndSettle(payload, requirements);

      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.valid).toBe(true);
        expect(result.data.transactionHash).toBe(MOCK_TX_HASH);
      }
    });

    it("returns error if verification fails", async () => {
      mockFacilitator.setVerifyResponse(
        createMockVerifyResponse({
          valid: false,
          error: "Invalid signature",
        })
      );

      const result = await client.verifyAndSettle(payload, requirements);

      expect(result.success).toBe(false);
      if (!result.success) {
        expect(result.error.message).toContain("Invalid signature");
      }
    });

    it("returns error if settlement fails", async () => {
      mockFacilitator.setVerifyResponse(createMockVerifyResponse({ valid: true }));
      mockFacilitator.setErrorResponse(500, "Settlement failed");

      // Need to only error on settle, not verify
      let requestCount = 0;
      const customFetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
        const url = typeof input === "string" ? input : input.toString();
        requestCount++;

        if (url.endsWith("/verify")) {
          return new Response(JSON.stringify({ valid: true }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }

        if (url.endsWith("/settle")) {
          return new Response("Settlement failed", { status: 500 });
        }

        return new Response("Not found", { status: 404 });
      };

      const customClient = new X402Client({
        facilitatorUrl: "https://mock.x402.org",
        fetch: customFetch,
      });

      const result = await customClient.verifyAndSettle(payload, requirements);

      expect(result.success).toBe(false);
      expect(requestCount).toBe(2); // Both verify and settle were called
    });

    it("calls verify then settle in order", async () => {
      mockFacilitator.setVerifyResponse(createMockVerifyResponse({ valid: true }));
      mockFacilitator.setSettleResponse(createMockSettleResponse({ success: true }));

      await client.verifyAndSettle(payload, requirements);

      const log = mockFacilitator.getRequestLog();
      expect(log.length).toBe(2);
      expect(log[0].url).toContain("/verify");
      expect(log[1].url).toContain("/settle");
    });
  });
});

// =============================================================================
// Payment Requirements Builder Tests
// =============================================================================

describe("buildPaymentRequirements()", () => {
  it("builds correct requirements from options", () => {
    const requirements = buildPaymentRequirements({
      payTo: "0x1234567890123456789012345678901234567890" as HexString,
      amount: "9.99",
      network: "base",
      resource: "x402-test-123",
      description: "Test payment",
    });

    expect(requirements.scheme).toBe("exact");
    expect(requirements.network).toBe("base");
    expect(requirements.maxAmountRequired).toBe("9990000"); // 9.99 * 1_000_000
    expect(requirements.asset).toBe(USDC_ADDRESSES.base);
    expect(requirements.payTo).toBe("0x1234567890123456789012345678901234567890");
    expect(requirements.resource).toBe("x402-test-123");
    expect(requirements.description).toBe("Test payment");
  });

  it("converts amount to smallest units (6 decimals)", () => {
    const requirements = buildPaymentRequirements({
      payTo: "0x1234567890123456789012345678901234567890" as HexString,
      amount: "1.50",
      network: "base",
      resource: "test",
    });

    expect(requirements.maxAmountRequired).toBe("1500000"); // 1.50 * 1_000_000
  });

  it("handles whole dollar amounts", () => {
    const requirements = buildPaymentRequirements({
      payTo: "0x1234567890123456789012345678901234567890" as HexString,
      amount: "100",
      network: "base",
      resource: "test",
    });

    expect(requirements.maxAmountRequired).toBe("100000000"); // 100 * 1_000_000
  });

  it("handles fractional cents", () => {
    const requirements = buildPaymentRequirements({
      payTo: "0x1234567890123456789012345678901234567890" as HexString,
      amount: "0.001",
      network: "base",
      resource: "test",
    });

    expect(requirements.maxAmountRequired).toBe("1000"); // 0.001 * 1_000_000
  });

  it("uses default timeout of 600 seconds", () => {
    const requirements = buildPaymentRequirements({
      payTo: "0x1234567890123456789012345678901234567890" as HexString,
      amount: "1.00",
      network: "base",
      resource: "test",
    });

    expect(requirements.maxTimeoutSeconds).toBe(600);
  });

  it("allows custom timeout", () => {
    const requirements = buildPaymentRequirements({
      payTo: "0x1234567890123456789012345678901234567890" as HexString,
      amount: "1.00",
      network: "base",
      resource: "test",
      timeoutSeconds: 1200,
    });

    expect(requirements.maxTimeoutSeconds).toBe(1200);
  });

  it("generates default description when not provided", () => {
    const requirements = buildPaymentRequirements({
      payTo: "0x1234567890123456789012345678901234567890" as HexString,
      amount: "1.00",
      network: "base",
      resource: "my-resource",
    });

    expect(requirements.description).toBe("Payment for my-resource");
  });

  it("throws on invalid amount (negative)", () => {
    expect(() =>
      buildPaymentRequirements({
        payTo: "0x1234567890123456789012345678901234567890" as HexString,
        amount: "-5.00",
        network: "base",
        resource: "test",
      })
    ).toThrow(/Invalid amount/);
  });

  it("throws on invalid amount (NaN)", () => {
    expect(() =>
      buildPaymentRequirements({
        payTo: "0x1234567890123456789012345678901234567890" as HexString,
        amount: "not-a-number",
        network: "base",
        resource: "test",
      })
    ).toThrow(/Invalid amount/);
  });

  it("uses correct USDC address for each network", () => {
    const networks = ["base", "base-sepolia", "ethereum", "ethereum-sepolia"] as const;

    for (const network of networks) {
      const requirements = buildPaymentRequirements({
        payTo: "0x1234567890123456789012345678901234567890" as HexString,
        amount: "1.00",
        network,
        resource: "test",
      });

      expect(requirements.asset).toBe(USDC_ADDRESSES[network]);
    }
  });
});

// =============================================================================
// Amount Formatting Tests
// =============================================================================

describe("formatAmount()", () => {
  it("formats smallest units to human-readable", () => {
    expect(formatAmount("1000000")).toBe("1.000000");
    expect(formatAmount("9990000")).toBe("9.990000");
    expect(formatAmount("100")).toBe("0.000100");
  });

  it("handles zero", () => {
    expect(formatAmount("0")).toBe("0.000000");
  });

  it("handles large amounts", () => {
    expect(formatAmount("1000000000000")).toBe("1000000.000000");
  });

  it("pads fractional part correctly", () => {
    expect(formatAmount("1")).toBe("0.000001");
    expect(formatAmount("10")).toBe("0.000010");
  });
});

// =============================================================================
// Payload Encoding/Decoding Tests
// =============================================================================

describe("encodePayload() / decodePayload()", () => {
  it("roundtrip works for payment payload", () => {
    const original = createTestPayload();

    const encoded = encodePayload(original);
    const decoded = decodePayload(encoded);

    expect(decoded.x402Version).toBe(original.x402Version);
    expect(decoded.scheme).toBe(original.scheme);
    expect(decoded.network).toBe(original.network);
    expect(decoded.payload.authorization.from).toBe(original.payload.authorization.from);
    expect(decoded.payload.authorization.value).toBe(original.payload.authorization.value);
  });

  it("handles bigint values", () => {
    const original = createTestPayload();
    original.payload.authorization.value = 123456789012345678901234567890n;

    const encoded = encodePayload(original);
    const decoded = decodePayload(encoded);

    expect(decoded.payload.authorization.value).toBe(123456789012345678901234567890n);
  });

  it("produces valid base64", () => {
    const payload = createTestPayload();
    const encoded = encodePayload(payload);

    // Base64 should only contain these characters
    expect(encoded).toMatch(/^[A-Za-z0-9+/]+=*$/);

    // Should be decodable
    expect(() => atob(encoded)).not.toThrow();
  });
});

// =============================================================================
// EIP-712 Helper Tests
// =============================================================================

describe("getUSDCDomain()", () => {
  it("returns correct domain for Base mainnet", () => {
    const domain = getUSDCDomain("base");

    expect(domain.name).toBe("USD Coin");
    expect(domain.version).toBe("2");
    expect(domain.chainId).toBe(8453n);
    expect(domain.verifyingContract).toBe(USDC_ADDRESSES.base);
  });

  it("returns correct domain for Base Sepolia", () => {
    const domain = getUSDCDomain("base-sepolia");

    expect(domain.chainId).toBe(84532n);
    expect(domain.verifyingContract).toBe(USDC_ADDRESSES["base-sepolia"]);
  });

  it("returns correct domain for Ethereum mainnet", () => {
    const domain = getUSDCDomain("ethereum");

    expect(domain.chainId).toBe(1n);
    expect(domain.verifyingContract).toBe(USDC_ADDRESSES.ethereum);
  });

  it("returns correct domain for Ethereum Sepolia", () => {
    const domain = getUSDCDomain("ethereum-sepolia");

    expect(domain.chainId).toBe(11155111n);
    expect(domain.verifyingContract).toBe(USDC_ADDRESSES["ethereum-sepolia"]);
  });
});

describe("buildTransferAuthorization()", () => {
  it("builds authorization with correct fields", () => {
    const from = "0xSender1234567890123456789012345678901234" as HexString;
    const to = "0xRecipient234567890123456789012345678901" as HexString;
    const amount = "1000000";
    const nonce = "0xNonce00000000000000000000000000000000000000000000000000000000" as HexString;

    const auth = buildTransferAuthorization(from, to, amount, nonce);

    expect(auth.from).toBe(from);
    expect(auth.to).toBe(to);
    expect(auth.value).toBe(1000000n);
    expect(auth.nonce).toBe(nonce);
  });

  it("sets validAfter to 1 minute in past", () => {
    const now = BigInt(Math.floor(Date.now() / 1000));
    const auth = buildTransferAuthorization(
      "0x1234" as HexString,
      "0x5678" as HexString,
      "1000000",
      "0xnonce" as HexString
    );

    // Should be roughly 60 seconds before now
    const expected = now - 60n;
    expect(auth.validAfter).toBeGreaterThanOrEqual(expected - 5n);
    expect(auth.validAfter).toBeLessThanOrEqual(expected + 5n);
  });

  it("sets validBefore using default validity (600 seconds)", () => {
    const now = BigInt(Math.floor(Date.now() / 1000));
    const auth = buildTransferAuthorization(
      "0x1234" as HexString,
      "0x5678" as HexString,
      "1000000",
      "0xnonce" as HexString
    );

    // Should be roughly 600 seconds after now
    const expected = now + 600n;
    expect(auth.validBefore).toBeGreaterThanOrEqual(expected - 5n);
    expect(auth.validBefore).toBeLessThanOrEqual(expected + 5n);
  });

  it("respects custom validity period", () => {
    const now = BigInt(Math.floor(Date.now() / 1000));
    const auth = buildTransferAuthorization(
      "0x1234" as HexString,
      "0x5678" as HexString,
      "1000000",
      "0xnonce" as HexString,
      1200 // 20 minutes
    );

    const expected = now + 1200n;
    expect(auth.validBefore).toBeGreaterThanOrEqual(expected - 5n);
    expect(auth.validBefore).toBeLessThanOrEqual(expected + 5n);
  });
});

describe("TRANSFER_WITH_AUTHORIZATION_TYPES", () => {
  it("has correct EIP-712 type structure", () => {
    const types = TRANSFER_WITH_AUTHORIZATION_TYPES.TransferWithAuthorization;

    expect(types).toContainEqual({ name: "from", type: "address" });
    expect(types).toContainEqual({ name: "to", type: "address" });
    expect(types).toContainEqual({ name: "value", type: "uint256" });
    expect(types).toContainEqual({ name: "validAfter", type: "uint256" });
    expect(types).toContainEqual({ name: "validBefore", type: "uint256" });
    expect(types).toContainEqual({ name: "nonce", type: "bytes32" });
  });

  it("has exactly 6 fields", () => {
    expect(TRANSFER_WITH_AUTHORIZATION_TYPES.TransferWithAuthorization.length).toBe(6);
  });
});
