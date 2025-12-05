/**
 * PE (Portable Executable) Parser
 *
 * Parses Windows PE executables for x402 protection.
 * Handles reading, modifying, and writing PE files.
 */

import type {
  ParsedExecutable,
  ExecutableSection,
  PEData,
  Result,
} from "@x402-protect/core";

// =============================================================================
// PE Constants
// =============================================================================

/** DOS header magic "MZ" */
const DOS_MAGIC = 0x5a4d;

/** PE signature "PE\0\0" */
const PE_SIGNATURE = 0x00004550;

/** Machine types */
const MACHINE_I386 = 0x014c;
const MACHINE_AMD64 = 0x8664;
const MACHINE_ARM64 = 0xaa64;

/** PE32+ magic (64-bit) */
const PE32_PLUS_MAGIC = 0x20b;

/** PE32 magic (32-bit) */
const PE32_MAGIC = 0x10b;

/** Section characteristics */
const IMAGE_SCN_CNT_CODE = 0x00000020;
const IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040;
const IMAGE_SCN_MEM_EXECUTE = 0x20000000;
const IMAGE_SCN_MEM_READ = 0x40000000;
const IMAGE_SCN_MEM_WRITE = 0x80000000;

/** Header sizes */
const DOS_HEADER_SIZE = 64;
const PE_FILE_HEADER_SIZE = 20;
const PE32_OPTIONAL_HEADER_SIZE = 224;
const PE32_PLUS_OPTIONAL_HEADER_SIZE = 240;
const SECTION_HEADER_SIZE = 40;

// =============================================================================
// PE Parser Implementation
// =============================================================================

/**
 * Parse a PE executable file
 */
export function parsePE(buffer: Uint8Array): Result<ParsedExecutable, string> {
  try {
    const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);

    // Parse DOS header
    const dosMagic = view.getUint16(0, true);
    if (dosMagic !== DOS_MAGIC) {
      return { success: false, error: "Invalid DOS header magic" };
    }

    const e_lfanew = view.getUint32(60, true); // Offset to PE header

    // Parse PE signature
    const peSignature = view.getUint32(e_lfanew, true);
    if (peSignature !== PE_SIGNATURE) {
      return { success: false, error: "Invalid PE signature" };
    }

    // Parse COFF File Header
    const coffOffset = e_lfanew + 4;
    const machine = view.getUint16(coffOffset, true);
    const numberOfSections = view.getUint16(coffOffset + 2, true);
    const sizeOfOptionalHeader = view.getUint16(coffOffset + 16, true);

    // Determine architecture
    let architecture: string;
    switch (machine) {
      case MACHINE_AMD64:
        architecture = "x64";
        break;
      case MACHINE_I386:
        architecture = "x86";
        break;
      case MACHINE_ARM64:
        architecture = "arm64";
        break;
      default:
        architecture = `unknown-${machine.toString(16)}`;
    }

    // Parse Optional Header
    const optionalOffset = coffOffset + PE_FILE_HEADER_SIZE;
    const optionalMagic = view.getUint16(optionalOffset, true);
    const is64Bit = optionalMagic === PE32_PLUS_MAGIC;

    // Get entry point and image base
    const entryPointRVA = view.getUint32(optionalOffset + 16, true);
    const imageBase = is64Bit
      ? view.getBigUint64(optionalOffset + 24, true)
      : BigInt(view.getUint32(optionalOffset + 28, true));

    const sectionAlignment = view.getUint32(optionalOffset + 32, true);
    const fileAlignment = view.getUint32(optionalOffset + 36, true);
    const checksum = view.getUint32(optionalOffset + 64, true);

    // Parse Section Headers
    const sectionTableOffset = optionalOffset + sizeOfOptionalHeader;
    const sections: ExecutableSection[] = [];

    for (let i = 0; i < numberOfSections; i++) {
      const sectionOffset = sectionTableOffset + i * SECTION_HEADER_SIZE;
      const section = parseSectionHeader(view, sectionOffset);
      sections.push(section);
    }

    // Build PE-specific data
    const peData: PEData = {
      dosHeader: {
        e_magic: dosMagic,
        e_lfanew,
      },
      peOffset: e_lfanew,
      machine,
      numberOfSections,
      sizeOfOptionalHeader,
      imageBase,
      sectionAlignment,
      fileAlignment,
      checksum,
    };

    // Calculate file offset of entry point
    const entryPointFileOffset = rvaToFileOffset(entryPointRVA, sections);

    return {
      success: true,
      data: {
        format: "pe",
        entryPoint: entryPointFileOffset,
        architecture,
        sections,
        buffer,
        formatData: peData,
      },
    };
  } catch (error) {
    return {
      success: false,
      error: `PE parsing error: ${error instanceof Error ? error.message : String(error)}`,
    };
  }
}

/**
 * Parse a single section header
 */
function parseSectionHeader(view: DataView, offset: number): ExecutableSection {
  // Section name (8 bytes, null-padded)
  const nameBytes = new Uint8Array(8);
  for (let i = 0; i < 8; i++) {
    nameBytes[i] = view.getUint8(offset + i);
  }
  const name = new TextDecoder("utf-8").decode(nameBytes).replace(/\0/g, "");

  return {
    name,
    virtualSize: view.getUint32(offset + 8, true),
    virtualAddress: view.getUint32(offset + 12, true),
    fileSize: view.getUint32(offset + 16, true),
    fileOffset: view.getUint32(offset + 20, true),
    flags: view.getUint32(offset + 36, true),
  };
}

/**
 * Convert RVA (Relative Virtual Address) to file offset
 */
function rvaToFileOffset(rva: number, sections: ExecutableSection[]): number {
  for (const section of sections) {
    const sectionEnd = section.virtualAddress + section.virtualSize;
    if (rva >= section.virtualAddress && rva < sectionEnd) {
      return section.fileOffset + (rva - section.virtualAddress);
    }
  }
  return rva; // Fallback
}

/**
 * Convert file offset to RVA
 */
function fileOffsetToRva(offset: number, sections: ExecutableSection[]): number {
  for (const section of sections) {
    const sectionEnd = section.fileOffset + section.fileSize;
    if (offset >= section.fileOffset && offset < sectionEnd) {
      return section.virtualAddress + (offset - section.fileOffset);
    }
  }
  return offset; // Fallback
}

// =============================================================================
// PE Modification Functions
// =============================================================================

/**
 * Add a new section to a PE file
 */
export function addSection(
  parsed: ParsedExecutable,
  name: string,
  data: Uint8Array,
  characteristics: number = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ
): Result<Uint8Array, string> {
  if (parsed.format !== "pe") {
    return { success: false, error: "Not a PE file" };
  }

  const peData = parsed.formatData as PEData;
  const buffer = parsed.buffer;

  try {
    // Calculate new section parameters
    const lastSection = parsed.sections[parsed.sections.length - 1];
    if (!lastSection) {
      return { success: false, error: "No sections found" };
    }

    // Align sizes
    const alignedVirtualSize = alignUp(data.length, peData.sectionAlignment);
    const alignedFileSize = alignUp(data.length, peData.fileAlignment);

    // Calculate new section's addresses
    const newVirtualAddress = alignUp(
      lastSection.virtualAddress + lastSection.virtualSize,
      peData.sectionAlignment
    );
    const newFileOffset = alignUp(
      lastSection.fileOffset + lastSection.fileSize,
      peData.fileAlignment
    );

    // Check if there's room for another section header
    const sectionTableEnd =
      peData.peOffset +
      4 +
      PE_FILE_HEADER_SIZE +
      peData.sizeOfOptionalHeader +
      (peData.numberOfSections + 1) * SECTION_HEADER_SIZE;

    const firstSectionStart = parsed.sections[0]?.fileOffset ?? 0;
    if (sectionTableEnd > firstSectionStart) {
      return { success: false, error: "No room for additional section header" };
    }

    // Create new buffer
    const newSize = newFileOffset + alignedFileSize;
    const newBuffer = new Uint8Array(newSize);

    // Copy original file
    newBuffer.set(buffer);

    // Zero out the space for new section (in case buffer is larger)
    newBuffer.fill(0, buffer.length);

    // Write new section data
    newBuffer.set(data, newFileOffset);

    // Create DataView for modifications
    const view = new DataView(newBuffer.buffer);

    // Update number of sections in COFF header
    view.setUint16(peData.peOffset + 4 + 2, peData.numberOfSections + 1, true);

    // Update SizeOfImage in optional header
    const optionalOffset = peData.peOffset + 4 + PE_FILE_HEADER_SIZE;
    const currentSizeOfImage = view.getUint32(optionalOffset + 56, true);
    const newSizeOfImage = alignUp(
      newVirtualAddress + alignedVirtualSize,
      peData.sectionAlignment
    );
    view.setUint32(optionalOffset + 56, newSizeOfImage, true);

    // Write new section header
    const newSectionHeaderOffset =
      peData.peOffset +
      4 +
      PE_FILE_HEADER_SIZE +
      peData.sizeOfOptionalHeader +
      peData.numberOfSections * SECTION_HEADER_SIZE;

    // Section name (8 bytes, null-padded)
    const nameBytes = new TextEncoder().encode(name.slice(0, 8).padEnd(8, "\0"));
    for (let i = 0; i < 8; i++) {
      view.setUint8(newSectionHeaderOffset + i, nameBytes[i] ?? 0);
    }

    // VirtualSize
    view.setUint32(newSectionHeaderOffset + 8, data.length, true);
    // VirtualAddress
    view.setUint32(newSectionHeaderOffset + 12, newVirtualAddress, true);
    // SizeOfRawData
    view.setUint32(newSectionHeaderOffset + 16, alignedFileSize, true);
    // PointerToRawData
    view.setUint32(newSectionHeaderOffset + 20, newFileOffset, true);
    // PointerToRelocations (0)
    view.setUint32(newSectionHeaderOffset + 24, 0, true);
    // PointerToLinenumbers (0)
    view.setUint32(newSectionHeaderOffset + 28, 0, true);
    // NumberOfRelocations (0)
    view.setUint16(newSectionHeaderOffset + 32, 0, true);
    // NumberOfLinenumbers (0)
    view.setUint16(newSectionHeaderOffset + 34, 0, true);
    // Characteristics
    view.setUint32(newSectionHeaderOffset + 36, characteristics, true);

    // Recalculate checksum (optional but recommended)
    const newChecksum = calculatePEChecksum(newBuffer);
    view.setUint32(optionalOffset + 64, newChecksum, true);

    return { success: true, data: newBuffer };
  } catch (error) {
    return {
      success: false,
      error: `Failed to add section: ${error instanceof Error ? error.message : String(error)}`,
    };
  }
}

/**
 * Update the entry point of a PE file
 */
export function updateEntryPoint(
  buffer: Uint8Array,
  newEntryPointRVA: number
): Result<Uint8Array, string> {
  try {
    const newBuffer = new Uint8Array(buffer);
    const view = new DataView(newBuffer.buffer);

    // Get PE offset
    const e_lfanew = view.getUint32(60, true);
    const optionalOffset = e_lfanew + 4 + PE_FILE_HEADER_SIZE;

    // Update AddressOfEntryPoint
    view.setUint32(optionalOffset + 16, newEntryPointRVA, true);

    // Recalculate checksum
    const newChecksum = calculatePEChecksum(newBuffer);
    view.setUint32(optionalOffset + 64, newChecksum, true);

    return { success: true, data: newBuffer };
  } catch (error) {
    return {
      success: false,
      error: `Failed to update entry point: ${error instanceof Error ? error.message : String(error)}`,
    };
  }
}

// =============================================================================
// Utility Functions
// =============================================================================

/**
 * Align a value up to the nearest multiple of alignment
 */
function alignUp(value: number, alignment: number): number {
  return Math.ceil(value / alignment) * alignment;
}

/**
 * Calculate PE checksum
 * Based on the algorithm from the PE specification
 */
function calculatePEChecksum(buffer: Uint8Array): number {
  const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);

  // Get checksum field offset
  const e_lfanew = view.getUint32(60, true);
  const checksumOffset = e_lfanew + 4 + PE_FILE_HEADER_SIZE + 64;

  let checksum = 0;
  const limit = 0x100000000; // 2^32

  // Process as 16-bit words
  for (let i = 0; i < buffer.length; i += 2) {
    // Skip the checksum field itself
    if (i === checksumOffset || i === checksumOffset + 2) {
      continue;
    }

    let word: number;
    if (i + 1 < buffer.length) {
      word = view.getUint16(i, true);
    } else {
      word = buffer[i] ?? 0;
    }

    checksum = (checksum + word) % limit;
    // Fold carry
    checksum = (checksum + (checksum >> 16)) & 0xffff;
  }

  // Add file size
  checksum = (checksum + buffer.length) % limit;

  return checksum;
}

/**
 * Check if a buffer is a valid PE file
 */
export function isPE(buffer: Uint8Array): boolean {
  if (buffer.length < DOS_HEADER_SIZE) {
    return false;
  }

  const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);

  // Check DOS magic
  const dosMagic = view.getUint16(0, true);
  if (dosMagic !== DOS_MAGIC) {
    return false;
  }

  // Check PE signature
  const e_lfanew = view.getUint32(60, true);
  if (e_lfanew + 4 > buffer.length) {
    return false;
  }

  const peSignature = view.getUint32(e_lfanew, true);
  return peSignature === PE_SIGNATURE;
}

// =============================================================================
// Exports
// =============================================================================

export const PE_CONSTANTS = {
  DOS_MAGIC,
  PE_SIGNATURE,
  MACHINE_I386,
  MACHINE_AMD64,
  MACHINE_ARM64,
  IMAGE_SCN_CNT_CODE,
  IMAGE_SCN_CNT_INITIALIZED_DATA,
  IMAGE_SCN_MEM_EXECUTE,
  IMAGE_SCN_MEM_READ,
  IMAGE_SCN_MEM_WRITE,
} as const;
