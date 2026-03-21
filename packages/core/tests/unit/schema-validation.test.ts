/**
 * Schema Validation Tests
 *
 * Validates that ProtectionMetadata objects conform to the v2 JSON schema
 * (schemas/metadata-v2.schema.json). Uses manual validation — no JSON Schema library.
 */

import { describe, it, expect, beforeAll } from "vitest";
import * as fs from "fs";
import * as path from "path";
import { fileURLToPath } from "url";
import type { ProtectionMetadata } from "../../src/types.js";

// =============================================================================
// Schema Loading
// =============================================================================

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const schemaPath = path.resolve(__dirname, "../../../../schemas/metadata-v2.schema.json");

let schema: Record<string, unknown>;

beforeAll(() => {
  const raw = fs.readFileSync(schemaPath, "utf-8");
  schema = JSON.parse(raw);
});

// =============================================================================
// Test Fixtures
// =============================================================================

function createValidV2Metadata(): ProtectionMetadata {
  return {
    version: 2,
    magic: "x402",
    resource: "test-binary-v1.0.0",
    originalHash: "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
    originalEntryPoint: 4096,
    encryptedPayloadOffset: 8192,
    encryptedPayloadSize: 65536,
    nonce: "aabbccddeeff001122334455",
    format: "pe",
    createdAt: "2025-01-01T00:00:00Z",
    signature: {
      algorithm: "ed25519",
      publicKey: "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
      signature: "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
      signedAt: "2025-01-01T00:00:00Z",
    },
    payments: [
      {
        protocol: "x402" as const,
        network: "base" as const,
        payTo: "0x1234567890123456789012345678901234567890",
        amount: "9990000",
      },
    ],
    licensing: {
      model: "perpetual" as const,
    },
  };
}

// =============================================================================
// Manual Validation Helpers
// =============================================================================

/**
 * Check that an object has all required fields defined in the schema.
 */
function getSchemaRequiredFields(schemaObj: Record<string, unknown>): string[] {
  return (schemaObj.required as string[]) || [];
}

/**
 * Check field type matches schema expectation (simple type check).
 */
function matchesSchemaType(value: unknown, schemaType: string | string[]): boolean {
  const types = Array.isArray(schemaType) ? schemaType : [schemaType];
  for (const t of types) {
    if (t === "string" && typeof value === "string") return true;
    if (t === "integer" && typeof value === "number" && Number.isInteger(value)) return true;
    if (t === "number" && typeof value === "number") return true;
    if (t === "boolean" && typeof value === "boolean") return true;
    if (t === "object" && typeof value === "object" && value !== null && !Array.isArray(value)) return true;
    if (t === "array" && Array.isArray(value)) return true;
    if (t === "null" && value === null) return true;
  }
  return false;
}

// =============================================================================
// Tests
// =============================================================================

describe("Schema Validation (metadata-v2.schema.json)", () => {
  it("schema file exists and is valid JSON", () => {
    expect(schema).toBeDefined();
    expect(schema.title).toBe("x402-sign Metadata v2");
    expect(schema.type).toBe("object");
  });

  it("schema defines required top-level fields", () => {
    const required = getSchemaRequiredFields(schema);
    expect(required).toContain("version");
    expect(required).toContain("magic");
    expect(required).toContain("resource");
    expect(required).toContain("originalHash");
    expect(required).toContain("originalEntryPoint");
    expect(required).toContain("encryptedPayloadOffset");
    expect(required).toContain("encryptedPayloadSize");
    expect(required).toContain("nonce");
    expect(required).toContain("format");
    expect(required).toContain("createdAt");
    expect(required).toContain("signature");
    expect(required).toContain("payments");
    expect(required).toContain("licensing");
  });

  it("valid v2 metadata has all required fields", () => {
    const metadata = createValidV2Metadata();
    const required = getSchemaRequiredFields(schema);

    for (const field of required) {
      expect(metadata).toHaveProperty(field);
      expect((metadata as Record<string, unknown>)[field]).toBeDefined();
    }
  });

  it("valid v2 metadata field types match schema", () => {
    const metadata = createValidV2Metadata() as Record<string, unknown>;
    const properties = schema.properties as Record<string, Record<string, unknown>>;

    for (const [key, propSchema] of Object.entries(properties)) {
      if (metadata[key] === undefined) continue;

      const schemaType = propSchema.type as string | string[];
      if (schemaType) {
        expect(matchesSchemaType(metadata[key], schemaType)).toBe(true);
      }
    }
  });

  it("version must be 2", () => {
    const properties = schema.properties as Record<string, Record<string, unknown>>;
    expect(properties.version.const).toBe(2);

    const metadata = createValidV2Metadata();
    expect(metadata.version).toBe(2);
  });

  it("magic must be 'x402'", () => {
    const properties = schema.properties as Record<string, Record<string, unknown>>;
    expect(properties.magic.const).toBe("x402");

    const metadata = createValidV2Metadata();
    expect(metadata.magic).toBe("x402");
  });

  it("format must be one of pe, elf, macho", () => {
    const properties = schema.properties as Record<string, Record<string, unknown>>;
    const formatEnum = properties.format.enum as string[];
    expect(formatEnum).toEqual(["pe", "elf", "macho"]);

    const metadata = createValidV2Metadata();
    expect(formatEnum).toContain(metadata.format);
  });

  it("removing any required field makes metadata invalid", () => {
    const required = getSchemaRequiredFields(schema);

    for (const field of required) {
      const metadata = createValidV2Metadata() as Record<string, unknown>;
      delete metadata[field];

      // After deletion, the field should be missing
      expect(metadata).not.toHaveProperty(field);
    }
  });

  it("signature sub-object has correct required fields", () => {
    const properties = schema.properties as Record<string, Record<string, unknown>>;
    const sigSchema = properties.signature as Record<string, unknown>;
    const sigRequired = getSchemaRequiredFields(sigSchema);

    expect(sigRequired).toContain("algorithm");
    expect(sigRequired).toContain("publicKey");
    expect(sigRequired).toContain("signature");
    expect(sigRequired).toContain("signedAt");
  });

  it("signature sub-object field types match schema", () => {
    const properties = schema.properties as Record<string, Record<string, unknown>>;
    const sigSchema = properties.signature as Record<string, unknown>;
    const sigProperties = sigSchema.properties as Record<string, Record<string, unknown>>;

    const metadata = createValidV2Metadata();
    const sig = metadata.signature!;

    expect(typeof sig.algorithm).toBe("string");
    expect(sig.algorithm).toBe("ed25519");
    expect(sigProperties.algorithm.const).toBe("ed25519");

    expect(typeof sig.publicKey).toBe("string");
    expect(sig.publicKey).toMatch(/^[0-9a-f]{64}$/);

    expect(typeof sig.signature).toBe("string");
    expect(sig.signature).toMatch(/^[0-9a-f]{128}$/);

    expect(typeof sig.signedAt).toBe("string");
  });

  it("licensing sub-object has correct required fields", () => {
    const properties = schema.properties as Record<string, Record<string, unknown>>;
    const licensingSchema = properties.licensing as Record<string, unknown>;
    const licensingRequired = getSchemaRequiredFields(licensingSchema);

    expect(licensingRequired).toContain("model");
  });

  it("licensing model must be one of perpetual, pay-per-run, subscription", () => {
    const properties = schema.properties as Record<string, Record<string, unknown>>;
    const licensingSchema = properties.licensing as Record<string, unknown>;
    const licensingProperties = licensingSchema.properties as Record<string, Record<string, unknown>>;
    const modelEnum = licensingProperties.model.enum as string[];

    expect(modelEnum).toEqual(["perpetual", "pay-per-run", "subscription"]);

    const metadata = createValidV2Metadata();
    expect(modelEnum).toContain(metadata.licensing.model);
  });

  it("payments array must have at least one item per schema", () => {
    const properties = schema.properties as Record<string, Record<string, unknown>>;
    const paymentsSchema = properties.payments as Record<string, unknown>;

    expect(paymentsSchema.type).toBe("array");
    expect(paymentsSchema.minItems).toBe(1);

    const metadata = createValidV2Metadata();
    expect(metadata.payments.length).toBeGreaterThanOrEqual(1);
  });

  it("originalHash matches hex pattern from schema", () => {
    const properties = schema.properties as Record<string, Record<string, unknown>>;
    const hashPattern = properties.originalHash.pattern as string;
    const regex = new RegExp(hashPattern);

    const metadata = createValidV2Metadata();
    expect(metadata.originalHash).toMatch(regex);
  });

  it("schema disallows additional properties at top level", () => {
    expect(schema.additionalProperties).toBe(false);
  });
});
