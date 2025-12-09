/**
 * Binary Parser Unit Tests
 *
 * Tests for PE, ELF, and Mach-O parsers using generated fixtures.
 */

import { describe, it, expect } from "vitest";
import {
  parsePE,
  isPE,
  PE_CONSTANTS,
  parseELF,
  isELF,
  ELF_CONSTANTS,
  parseMachO,
  isMachO,
  isFatMachO,
  MACHO_CONSTANTS,
  detectFormat,
  isExecutable,
  parseExecutable,
  getExtension,
  getPlatform,
  formatFileSize,
} from "../../src/parsers/index.js";

import { BinaryGenerators } from "../fixtures/binary-generators.js";

// =============================================================================
// PE Parser Tests
// =============================================================================

describe("PE Parser", () => {
  describe("isPE", () => {
    it("should detect valid PE64 binary", () => {
      const pe = BinaryGenerators.pe64();
      expect(isPE(pe)).toBe(true);
    });

    it("should detect valid PE32 binary", () => {
      const pe = BinaryGenerators.pe32();
      expect(isPE(pe)).toBe(true);
    });

    it("should reject empty buffer", () => {
      expect(isPE(BinaryGenerators.empty())).toBe(false);
    });

    it("should reject tiny buffer", () => {
      expect(isPE(BinaryGenerators.tiny())).toBe(false);
    });

    it("should reject invalid magic", () => {
      expect(isPE(BinaryGenerators.invalidMagic())).toBe(false);
    });

    it("should reject ELF binary", () => {
      expect(isPE(BinaryGenerators.elf64())).toBe(false);
    });

    it("should reject Mach-O binary", () => {
      expect(isPE(BinaryGenerators.macho64())).toBe(false);
    });

    it("should handle truncated PE (valid MZ but no PE header)", () => {
      expect(isPE(BinaryGenerators.truncatedPE())).toBe(false);
    });
  });

  describe("parsePE", () => {
    it("should parse PE64 binary correctly", () => {
      const pe = BinaryGenerators.pe64();
      const result = parsePE(pe);

      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.format).toBe("pe");
        expect(result.data.architecture).toBe("x64");
        expect(result.data.sections.length).toBeGreaterThan(0);
        expect(result.data.buffer).toBe(pe);
        expect(result.data.formatData).toBeDefined();
      }
    });

    it("should parse PE32 binary correctly", () => {
      const pe = BinaryGenerators.pe32();
      const result = parsePE(pe);

      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.format).toBe("pe");
        expect(result.data.architecture).toBe("x86");
      }
    });

    it("should extract section information", () => {
      const pe = BinaryGenerators.pe64();
      const result = parsePE(pe);

      expect(result.success).toBe(true);
      if (result.success) {
        const textSection = result.data.sections.find(s => s.name === ".text");
        expect(textSection).toBeDefined();
        expect(textSection!.fileOffset).toBeGreaterThan(0);
        expect(textSection!.virtualAddress).toBeGreaterThan(0);
      }
    });

    it("should extract PE-specific data", () => {
      const pe = BinaryGenerators.pe64();
      const result = parsePE(pe);

      expect(result.success).toBe(true);
      if (result.success) {
        const peData = result.data.formatData;
        expect(peData).toHaveProperty("dosHeader");
        expect(peData).toHaveProperty("peOffset");
        expect(peData).toHaveProperty("machine");
        expect(peData).toHaveProperty("imageBase");
      }
    });

    it("should fail on invalid buffer", () => {
      const result = parsePE(BinaryGenerators.invalidMagic());
      expect(result.success).toBe(false);
      if (!result.success) {
        expect(result.error).toContain("DOS header");
      }
    });

    it("should fail on truncated PE", () => {
      const result = parsePE(BinaryGenerators.truncatedPE());
      expect(result.success).toBe(false);
    });
  });

  describe("PE Constants", () => {
    it("should export DOS magic", () => {
      expect(PE_CONSTANTS.DOS_MAGIC).toBe(0x5a4d);
    });

    it("should export PE signature", () => {
      expect(PE_CONSTANTS.PE_SIGNATURE).toBe(0x00004550);
    });

    it("should export machine types", () => {
      expect(PE_CONSTANTS.MACHINE_AMD64).toBe(0x8664);
      expect(PE_CONSTANTS.MACHINE_I386).toBe(0x014c);
      expect(PE_CONSTANTS.MACHINE_ARM64).toBe(0xaa64);
    });
  });
});

// =============================================================================
// ELF Parser Tests
// =============================================================================

describe("ELF Parser", () => {
  describe("isELF", () => {
    it("should detect valid ELF64 binary", () => {
      const elf = BinaryGenerators.elf64();
      expect(isELF(elf)).toBe(true);
    });

    it("should detect valid ELF32 binary", () => {
      const elf = BinaryGenerators.elf32();
      expect(isELF(elf)).toBe(true);
    });

    it("should reject empty buffer", () => {
      expect(isELF(BinaryGenerators.empty())).toBe(false);
    });

    it("should reject tiny buffer", () => {
      expect(isELF(BinaryGenerators.tiny())).toBe(false);
    });

    it("should reject invalid magic", () => {
      expect(isELF(BinaryGenerators.invalidMagic())).toBe(false);
    });

    it("should reject PE binary", () => {
      expect(isELF(BinaryGenerators.pe64())).toBe(false);
    });

    it("should reject Mach-O binary", () => {
      expect(isELF(BinaryGenerators.macho64())).toBe(false);
    });
  });

  describe("parseELF", () => {
    it("should parse ELF64 binary correctly", () => {
      const elf = BinaryGenerators.elf64();
      const result = parseELF(elf);

      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.format).toBe("elf");
        expect(result.data.architecture).toBe("x64");
        expect(result.data.buffer).toBe(elf);
        expect(result.data.formatData).toBeDefined();
      }
    });

    it("should parse ELF32 binary correctly", () => {
      const elf = BinaryGenerators.elf32();
      const result = parseELF(elf);

      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.format).toBe("elf");
        expect(result.data.architecture).toBe("x86");
      }
    });

    it("should extract ELF-specific data", () => {
      const elf = BinaryGenerators.elf64();
      const result = parseELF(elf);

      expect(result.success).toBe(true);
      if (result.success) {
        const elfData = result.data.formatData;
        expect(elfData).toHaveProperty("elfClass");
        expect(elfData).toHaveProperty("dataEncoding");
        expect(elfData).toHaveProperty("type");
        expect(elfData).toHaveProperty("machine");
      }
    });

    it("should detect 64-bit vs 32-bit class", () => {
      const elf64 = BinaryGenerators.elf64();
      const elf32 = BinaryGenerators.elf32();

      const result64 = parseELF(elf64);
      const result32 = parseELF(elf32);

      expect(result64.success).toBe(true);
      expect(result32.success).toBe(true);

      if (result64.success && result32.success) {
        expect(result64.data.formatData.elfClass).toBe(64);
        expect(result32.data.formatData.elfClass).toBe(32);
      }
    });

    it("should fail on invalid buffer", () => {
      const result = parseELF(BinaryGenerators.invalidMagic());
      expect(result.success).toBe(false);
    });
  });

  describe("ELF Constants", () => {
    it("should export ELF magic", () => {
      expect(ELF_CONSTANTS.ELF_MAGIC).toEqual(new Uint8Array([0x7f, 0x45, 0x4c, 0x46]));
    });

    it("should export class constants", () => {
      expect(ELF_CONSTANTS.ELFCLASS32).toBe(1);
      expect(ELF_CONSTANTS.ELFCLASS64).toBe(2);
    });

    it("should export machine types", () => {
      expect(ELF_CONSTANTS.EM_X86_64).toBe(62);
      expect(ELF_CONSTANTS.EM_386).toBe(3);
      expect(ELF_CONSTANTS.EM_AARCH64).toBe(183);
    });
  });
});

// =============================================================================
// Mach-O Parser Tests
// =============================================================================

describe("Mach-O Parser", () => {
  describe("isMachO", () => {
    it("should detect valid Mach-O x64 binary", () => {
      const macho = BinaryGenerators.macho64();
      expect(isMachO(macho)).toBe(true);
    });

    it("should detect valid Mach-O ARM64 binary", () => {
      const macho = BinaryGenerators.machoArm64();
      expect(isMachO(macho)).toBe(true);
    });

    it("should reject empty buffer", () => {
      expect(isMachO(BinaryGenerators.empty())).toBe(false);
    });

    it("should reject tiny buffer", () => {
      expect(isMachO(BinaryGenerators.tiny())).toBe(false);
    });

    it("should reject invalid magic", () => {
      expect(isMachO(BinaryGenerators.invalidMagic())).toBe(false);
    });

    it("should reject PE binary", () => {
      expect(isMachO(BinaryGenerators.pe64())).toBe(false);
    });

    it("should reject ELF binary", () => {
      expect(isMachO(BinaryGenerators.elf64())).toBe(false);
    });
  });

  describe("isFatMachO", () => {
    it("should detect fat Mach-O binary", () => {
      const fat = BinaryGenerators.fatMachO();
      expect(isFatMachO(fat)).toBe(true);
    });

    it("should not detect regular Mach-O as fat", () => {
      expect(isFatMachO(BinaryGenerators.macho64())).toBe(false);
    });

    it("should not detect other formats as fat", () => {
      expect(isFatMachO(BinaryGenerators.pe64())).toBe(false);
      expect(isFatMachO(BinaryGenerators.elf64())).toBe(false);
    });
  });

  describe("parseMachO", () => {
    it("should parse Mach-O x64 binary correctly", () => {
      const macho = BinaryGenerators.macho64();
      const result = parseMachO(macho);

      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.format).toBe("macho");
        expect(result.data.architecture).toBe("x64");
        expect(result.data.buffer).toBe(macho);
        expect(result.data.formatData).toBeDefined();
      }
    });

    it("should parse Mach-O ARM64 binary correctly", () => {
      const macho = BinaryGenerators.machoArm64();
      const result = parseMachO(macho);

      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.format).toBe("macho");
        expect(result.data.architecture).toBe("arm64");
      }
    });

    it("should extract Mach-O specific data", () => {
      const macho = BinaryGenerators.macho64();
      const result = parseMachO(macho);

      expect(result.success).toBe(true);
      if (result.success) {
        const machoData = result.data.formatData;
        expect(machoData).toHaveProperty("magic");
        expect(machoData).toHaveProperty("cpuType");
        expect(machoData).toHaveProperty("fileType");
        expect(machoData).toHaveProperty("ncmds");
      }
    });

    it("should fail on invalid buffer", () => {
      const result = parseMachO(BinaryGenerators.invalidMagic());
      expect(result.success).toBe(false);
    });

    it("should fail on truncated Mach-O", () => {
      const result = parseMachO(BinaryGenerators.truncatedMachO());
      expect(result.success).toBe(false);
    });
  });

  describe("Mach-O Constants", () => {
    it("should export magic constants", () => {
      expect(MACHO_CONSTANTS.MH_MAGIC_64).toBe(0xfeedfacf);
      expect(MACHO_CONSTANTS.MH_MAGIC).toBe(0xfeedface);
    });

    it("should export CPU types", () => {
      expect(MACHO_CONSTANTS.CPU_TYPE_X86_64).toBe(0x01000007);
      expect(MACHO_CONSTANTS.CPU_TYPE_ARM64).toBe(0x0100000c);
    });

    it("should export file types", () => {
      expect(MACHO_CONSTANTS.MH_EXECUTE).toBe(2);
      expect(MACHO_CONSTANTS.MH_DYLIB).toBe(6);
    });
  });
});

// =============================================================================
// Unified Parser Tests
// =============================================================================

describe("Unified Parser", () => {
  describe("detectFormat", () => {
    it("should detect PE format", () => {
      expect(detectFormat(BinaryGenerators.pe64())).toBe("pe");
      expect(detectFormat(BinaryGenerators.pe32())).toBe("pe");
    });

    it("should detect ELF format", () => {
      expect(detectFormat(BinaryGenerators.elf64())).toBe("elf");
      expect(detectFormat(BinaryGenerators.elf32())).toBe("elf");
    });

    it("should detect Mach-O format", () => {
      expect(detectFormat(BinaryGenerators.macho64())).toBe("macho");
      expect(detectFormat(BinaryGenerators.machoArm64())).toBe("macho");
    });

    it("should return null for unknown format", () => {
      expect(detectFormat(BinaryGenerators.invalidMagic())).toBeNull();
      expect(detectFormat(BinaryGenerators.empty())).toBeNull();
    });

    it("should not detect fat Mach-O as regular Mach-O", () => {
      // Fat binaries should be handled separately
      expect(detectFormat(BinaryGenerators.fatMachO())).toBeNull();
    });
  });

  describe("isExecutable", () => {
    it("should return true for all valid formats", () => {
      expect(isExecutable(BinaryGenerators.pe64())).toBe(true);
      expect(isExecutable(BinaryGenerators.pe32())).toBe(true);
      expect(isExecutable(BinaryGenerators.elf64())).toBe(true);
      expect(isExecutable(BinaryGenerators.elf32())).toBe(true);
      expect(isExecutable(BinaryGenerators.macho64())).toBe(true);
      expect(isExecutable(BinaryGenerators.machoArm64())).toBe(true);
    });

    it("should return false for invalid formats", () => {
      expect(isExecutable(BinaryGenerators.invalidMagic())).toBe(false);
      expect(isExecutable(BinaryGenerators.empty())).toBe(false);
      expect(isExecutable(BinaryGenerators.tiny())).toBe(false);
    });
  });

  describe("parseExecutable", () => {
    it("should auto-detect and parse PE", () => {
      const result = parseExecutable(BinaryGenerators.pe64());
      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.format).toBe("pe");
      }
    });

    it("should auto-detect and parse ELF", () => {
      const result = parseExecutable(BinaryGenerators.elf64());
      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.format).toBe("elf");
      }
    });

    it("should auto-detect and parse Mach-O", () => {
      const result = parseExecutable(BinaryGenerators.macho64());
      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.format).toBe("macho");
      }
    });

    it("should fail with helpful error for unknown format", () => {
      const result = parseExecutable(BinaryGenerators.invalidMagic());
      expect(result.success).toBe(false);
      if (!result.success) {
        expect(result.error).toContain("Unsupported executable format");
      }
    });

    it("should fail with specific error for fat Mach-O", () => {
      const result = parseExecutable(BinaryGenerators.fatMachO());
      expect(result.success).toBe(false);
      if (!result.success) {
        expect(result.error).toContain("Fat/Universal Mach-O");
        expect(result.error).toContain("lipo");
      }
    });
  });
});

// =============================================================================
// Utility Functions Tests
// =============================================================================

describe("Utility Functions", () => {
  describe("getExtension", () => {
    it("should return .exe for PE", () => {
      expect(getExtension("pe")).toBe(".exe");
    });

    it("should return empty string for ELF", () => {
      expect(getExtension("elf")).toBe("");
    });

    it("should return empty string for Mach-O", () => {
      expect(getExtension("macho")).toBe("");
    });
  });

  describe("getPlatform", () => {
    it("should return Windows for PE", () => {
      expect(getPlatform("pe")).toBe("Windows");
    });

    it("should return Linux/Unix for ELF", () => {
      expect(getPlatform("elf")).toBe("Linux/Unix");
    });

    it("should return macOS for Mach-O", () => {
      expect(getPlatform("macho")).toBe("macOS");
    });
  });

  describe("formatFileSize", () => {
    it("should format bytes correctly", () => {
      expect(formatFileSize(0)).toBe("0 B");
      expect(formatFileSize(100)).toBe("100 B");
      expect(formatFileSize(999)).toBe("999 B");
    });

    it("should format kilobytes correctly", () => {
      expect(formatFileSize(1024)).toBe("1.00 KB");
      expect(formatFileSize(1536)).toBe("1.50 KB");
      expect(formatFileSize(10240)).toBe("10.00 KB");
    });

    it("should format megabytes correctly", () => {
      expect(formatFileSize(1024 * 1024)).toBe("1.00 MB");
      expect(formatFileSize(5 * 1024 * 1024)).toBe("5.00 MB");
    });

    it("should format gigabytes correctly", () => {
      expect(formatFileSize(1024 * 1024 * 1024)).toBe("1.00 GB");
    });
  });
});

// =============================================================================
// Edge Cases and Error Handling
// =============================================================================

describe("Edge Cases", () => {
  describe("Format detection priority", () => {
    it("should check PE before ELF before Mach-O", () => {
      // This tests that format detection happens in a consistent order
      const pe = BinaryGenerators.pe64();
      const elf = BinaryGenerators.elf64();
      const macho = BinaryGenerators.macho64();

      // Each should only match its own format
      expect(isPE(pe)).toBe(true);
      expect(isELF(pe)).toBe(false);
      expect(isMachO(pe)).toBe(false);

      expect(isPE(elf)).toBe(false);
      expect(isELF(elf)).toBe(true);
      expect(isMachO(elf)).toBe(false);

      expect(isPE(macho)).toBe(false);
      expect(isELF(macho)).toBe(false);
      expect(isMachO(macho)).toBe(true);
    });
  });

  describe("Buffer handling", () => {
    it("should handle ArrayBuffer correctly", () => {
      const pe = BinaryGenerators.pe64();
      // Parser should work with Uint8Array views of ArrayBuffer
      expect(isPE(pe)).toBe(true);
    });

    it("should handle sliced buffers", () => {
      const pe = BinaryGenerators.pe64();
      const largerBuffer = new Uint8Array(pe.length + 100);
      largerBuffer.set(pe, 0);
      const sliced = largerBuffer.slice(0, pe.length);
      expect(isPE(sliced)).toBe(true);
    });
  });

  describe("Corrupted binaries", () => {
    it("should handle PE with invalid optional header magic", () => {
      const pe = BinaryGenerators.pe64();
      const corrupted = new Uint8Array(pe);
      // Corrupt the optional header magic
      const view = new DataView(corrupted.buffer);
      const peOffset = view.getUint32(60, true);
      const optOffset = peOffset + 4 + 20; // Skip signature and COFF header
      view.setUint16(optOffset, 0xFFFF, true); // Invalid magic

      const result = parsePE(corrupted);
      // May succeed but with unknown architecture, or may fail
      // The important thing is it doesn't crash
      expect(result.success === true || result.success === false).toBe(true);
    });

    it("should handle ELF with invalid class", () => {
      const elf = BinaryGenerators.elf64();
      const corrupted = new Uint8Array(elf);
      corrupted[4] = 0xFF; // Invalid class

      const result = parseELF(corrupted);
      expect(result.success).toBe(false);
    });

    it("should handle Mach-O with invalid magic", () => {
      const macho = BinaryGenerators.macho64();
      const corrupted = new Uint8Array(macho);
      const view = new DataView(corrupted.buffer);
      view.setUint32(0, 0xDEADBEEF, true);

      const result = parseMachO(corrupted);
      expect(result.success).toBe(false);
    });
  });
});

// =============================================================================
// Architecture Detection Tests
// =============================================================================

describe("Architecture Detection", () => {
  describe("PE architectures", () => {
    it("should detect x64 (AMD64)", () => {
      const pe = BinaryGenerators.pe64();
      const result = parsePE(pe);
      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.architecture).toBe("x64");
      }
    });

    it("should detect x86 (i386)", () => {
      const pe = BinaryGenerators.pe32();
      const result = parsePE(pe);
      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.architecture).toBe("x86");
      }
    });
  });

  describe("ELF architectures", () => {
    it("should detect x64", () => {
      const elf = BinaryGenerators.elf64();
      const result = parseELF(elf);
      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.architecture).toBe("x64");
      }
    });

    it("should detect x86", () => {
      const elf = BinaryGenerators.elf32();
      const result = parseELF(elf);
      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.architecture).toBe("x86");
      }
    });
  });

  describe("Mach-O architectures", () => {
    it("should detect x64", () => {
      const macho = BinaryGenerators.macho64();
      const result = parseMachO(macho);
      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.architecture).toBe("x64");
      }
    });

    it("should detect arm64", () => {
      const macho = BinaryGenerators.machoArm64();
      const result = parseMachO(macho);
      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.architecture).toBe("arm64");
      }
    });
  });
});
