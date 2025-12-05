/**
 * ELF (Executable and Linkable Format) Parser
 *
 * Parses Linux/Unix ELF executables for x402 protection.
 */

import type {
  ParsedExecutable,
  ExecutableSection,
  ELFData,
  Result,
} from "@x402-protect/core";

// =============================================================================
// ELF Constants
// =============================================================================

/** ELF magic bytes */
const ELF_MAGIC = new Uint8Array([0x7f, 0x45, 0x4c, 0x46]); // \x7FELF

/** ELF class */
const ELFCLASS32 = 1;
const ELFCLASS64 = 2;

/** Data encoding */
const ELFDATA2LSB = 1; // Little endian
const ELFDATA2MSB = 2; // Big endian

/** ELF type */
const ET_EXEC = 2; // Executable file
const ET_DYN = 3; // Shared object file (PIE executables)

/** Machine types */
const EM_386 = 3; // Intel 80386
const EM_X86_64 = 62; // AMD x86-64
const EM_ARM = 40; // ARM
const EM_AARCH64 = 183; // ARM 64-bit

/** Section header types */
const SHT_NULL = 0;
const SHT_PROGBITS = 1;
const SHT_NOTE = 7;

/** Section flags */
const SHF_WRITE = 0x1;
const SHF_ALLOC = 0x2;
const SHF_EXECINSTR = 0x4;

/** Program header types */
const PT_NULL = 0;
const PT_LOAD = 1;
const PT_NOTE = 4;

/** Header sizes */
const ELF32_HEADER_SIZE = 52;
const ELF64_HEADER_SIZE = 64;
const ELF32_PHDR_SIZE = 32;
const ELF64_PHDR_SIZE = 56;
const ELF32_SHDR_SIZE = 40;
const ELF64_SHDR_SIZE = 64;

// =============================================================================
// ELF Parser Implementation
// =============================================================================

/**
 * Parse an ELF executable file
 */
export function parseELF(buffer: Uint8Array): Result<ParsedExecutable, string> {
  try {
    const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);

    // Check ELF magic
    for (let i = 0; i < 4; i++) {
      if (buffer[i] !== ELF_MAGIC[i]) {
        return { success: false, error: "Invalid ELF magic" };
      }
    }

    // Get ELF class (32 or 64 bit)
    const elfClass = buffer[4];
    if (elfClass !== ELFCLASS32 && elfClass !== ELFCLASS64) {
      return { success: false, error: `Unsupported ELF class: ${elfClass}` };
    }
    const is64Bit = elfClass === ELFCLASS64;

    // Get data encoding
    const dataEncoding = buffer[5];
    if (dataEncoding !== ELFDATA2LSB && dataEncoding !== ELFDATA2MSB) {
      return { success: false, error: `Unsupported data encoding: ${dataEncoding}` };
    }
    const isLittleEndian = dataEncoding === ELFDATA2LSB;

    // Parse header based on class
    let elfData: ELFData;
    let entryPoint: number;
    let architecture: string;

    if (is64Bit) {
      const parsed = parseELF64Header(view, isLittleEndian);
      elfData = parsed.data;
      entryPoint = Number(parsed.entry);
      architecture = getArchitecture(parsed.machine);
    } else {
      const parsed = parseELF32Header(view, isLittleEndian);
      elfData = parsed.data;
      entryPoint = Number(parsed.entry);
      architecture = getArchitecture(parsed.machine);
    }

    // Parse section headers
    const sections = parseSectionHeaders(
      buffer,
      view,
      elfData,
      is64Bit,
      isLittleEndian
    );

    // Convert entry point (virtual address) to file offset
    const entryFileOffset = virtualToFileOffset(entryPoint, buffer, elfData, is64Bit, isLittleEndian);

    return {
      success: true,
      data: {
        format: "elf",
        entryPoint: entryFileOffset,
        architecture,
        sections,
        buffer,
        formatData: elfData,
      },
    };
  } catch (error) {
    return {
      success: false,
      error: `ELF parsing error: ${error instanceof Error ? error.message : String(error)}`,
    };
  }
}

/**
 * Parse 64-bit ELF header
 */
function parseELF64Header(
  view: DataView,
  littleEndian: boolean
): { data: ELFData; entry: bigint; machine: number } {
  const type = view.getUint16(16, littleEndian);
  const machine = view.getUint16(18, littleEndian);
  const entry = view.getBigUint64(24, littleEndian);
  const phoff = view.getBigUint64(32, littleEndian);
  const shoff = view.getBigUint64(40, littleEndian);
  const phnum = view.getUint16(56, littleEndian);
  const shnum = view.getUint16(60, littleEndian);

  return {
    data: {
      elfClass: 64,
      dataEncoding: littleEndian ? "little" : "big",
      type,
      machine,
      phoff,
      shoff,
      phnum,
      shnum,
    },
    entry,
    machine,
  };
}

/**
 * Parse 32-bit ELF header
 */
function parseELF32Header(
  view: DataView,
  littleEndian: boolean
): { data: ELFData; entry: bigint; machine: number } {
  const type = view.getUint16(16, littleEndian);
  const machine = view.getUint16(18, littleEndian);
  const entry = view.getUint32(24, littleEndian);
  const phoff = view.getUint32(28, littleEndian);
  const shoff = view.getUint32(32, littleEndian);
  const phnum = view.getUint16(44, littleEndian);
  const shnum = view.getUint16(48, littleEndian);

  return {
    data: {
      elfClass: 32,
      dataEncoding: littleEndian ? "little" : "big",
      type,
      machine,
      phoff: BigInt(phoff),
      shoff: BigInt(shoff),
      phnum,
      shnum,
    },
    entry: BigInt(entry),
    machine,
  };
}

/**
 * Get architecture name from machine type
 */
function getArchitecture(machine: number): string {
  switch (machine) {
    case EM_X86_64:
      return "x64";
    case EM_386:
      return "x86";
    case EM_AARCH64:
      return "arm64";
    case EM_ARM:
      return "arm";
    default:
      return `unknown-${machine.toString(16)}`;
  }
}

/**
 * Parse section headers
 */
function parseSectionHeaders(
  buffer: Uint8Array,
  view: DataView,
  elfData: ELFData,
  is64Bit: boolean,
  littleEndian: boolean
): ExecutableSection[] {
  const sections: ExecutableSection[] = [];
  const shoff = Number(elfData.shoff);
  const shdrSize = is64Bit ? ELF64_SHDR_SIZE : ELF32_SHDR_SIZE;

  // Get string table section index
  const shstrndx = is64Bit
    ? view.getUint16(62, littleEndian)
    : view.getUint16(50, littleEndian);

  // Read string table
  let stringTable: Uint8Array | null = null;
  if (shstrndx < elfData.shnum) {
    const strSecOffset = shoff + shstrndx * shdrSize;
    const strSecFileOffset = is64Bit
      ? Number(view.getBigUint64(strSecOffset + 24, littleEndian))
      : view.getUint32(strSecOffset + 16, littleEndian);
    const strSecSize = is64Bit
      ? Number(view.getBigUint64(strSecOffset + 32, littleEndian))
      : view.getUint32(strSecOffset + 20, littleEndian);

    stringTable = buffer.slice(strSecFileOffset, strSecFileOffset + strSecSize);
  }

  // Parse each section
  for (let i = 0; i < elfData.shnum; i++) {
    const offset = shoff + i * shdrSize;

    let name = `section_${i}`;
    let virtualAddress: number;
    let virtualSize: number;
    let fileOffset: number;
    let fileSize: number;
    let flags: number;

    if (is64Bit) {
      const nameOffset = view.getUint32(offset, littleEndian);
      if (stringTable && nameOffset < stringTable.length) {
        name = readNullTerminatedString(stringTable, nameOffset);
      }
      virtualAddress = Number(view.getBigUint64(offset + 16, littleEndian));
      fileOffset = Number(view.getBigUint64(offset + 24, littleEndian));
      virtualSize = Number(view.getBigUint64(offset + 32, littleEndian));
      fileSize = virtualSize;
      flags = Number(view.getBigUint64(offset + 8, littleEndian));
    } else {
      const nameOffset = view.getUint32(offset, littleEndian);
      if (stringTable && nameOffset < stringTable.length) {
        name = readNullTerminatedString(stringTable, nameOffset);
      }
      virtualAddress = view.getUint32(offset + 12, littleEndian);
      fileOffset = view.getUint32(offset + 16, littleEndian);
      virtualSize = view.getUint32(offset + 20, littleEndian);
      fileSize = virtualSize;
      flags = view.getUint32(offset + 8, littleEndian);
    }

    sections.push({
      name,
      virtualAddress,
      virtualSize,
      fileOffset,
      fileSize,
      flags,
    });
  }

  return sections;
}

/**
 * Read null-terminated string from buffer
 */
function readNullTerminatedString(buffer: Uint8Array, offset: number): string {
  let end = offset;
  while (end < buffer.length && buffer[end] !== 0) {
    end++;
  }
  return new TextDecoder("utf-8").decode(buffer.slice(offset, end));
}

/**
 * Convert virtual address to file offset using program headers
 */
function virtualToFileOffset(
  vaddr: number,
  buffer: Uint8Array,
  elfData: ELFData,
  is64Bit: boolean,
  littleEndian: boolean
): number {
  const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
  const phoff = Number(elfData.phoff);
  const phdrSize = is64Bit ? ELF64_PHDR_SIZE : ELF32_PHDR_SIZE;

  for (let i = 0; i < elfData.phnum; i++) {
    const offset = phoff + i * phdrSize;

    let type: number;
    let pVaddr: number;
    let pOffset: number;
    let pMemsz: number;

    if (is64Bit) {
      type = view.getUint32(offset, littleEndian);
      pOffset = Number(view.getBigUint64(offset + 8, littleEndian));
      pVaddr = Number(view.getBigUint64(offset + 16, littleEndian));
      pMemsz = Number(view.getBigUint64(offset + 40, littleEndian));
    } else {
      type = view.getUint32(offset, littleEndian);
      pOffset = view.getUint32(offset + 4, littleEndian);
      pVaddr = view.getUint32(offset + 8, littleEndian);
      pMemsz = view.getUint32(offset + 20, littleEndian);
    }

    if (type === PT_LOAD && vaddr >= pVaddr && vaddr < pVaddr + pMemsz) {
      return pOffset + (vaddr - pVaddr);
    }
  }

  return vaddr; // Fallback
}

// =============================================================================
// ELF Modification Functions
// =============================================================================

/**
 * Add a new section to an ELF file
 * This is more complex than PE due to ELF's structure
 */
export function addSection(
  parsed: ParsedExecutable,
  name: string,
  data: Uint8Array,
  flags: number = SHF_ALLOC
): Result<Uint8Array, string> {
  if (parsed.format !== "elf") {
    return { success: false, error: "Not an ELF file" };
  }

  const elfData = parsed.formatData as ELFData;
  const buffer = parsed.buffer;
  const is64Bit = elfData.elfClass === 64;
  const littleEndian = elfData.dataEncoding === "little";

  try {
    // For ELF, we'll append the section at the end
    // and add a new section header entry

    const shdrSize = is64Bit ? ELF64_SHDR_SIZE : ELF32_SHDR_SIZE;
    const shoff = Number(elfData.shoff);

    // Calculate where to put new section data (after current end)
    const alignedOffset = alignUp(buffer.length, 16);

    // Calculate new section header table offset (after new section)
    const newShoff = alignUp(alignedOffset + data.length, 16);

    // Create new buffer
    const newSize = newShoff + (elfData.shnum + 1) * shdrSize + name.length + 1;
    const newBuffer = new Uint8Array(newSize);
    newBuffer.set(buffer);

    // Write section data
    newBuffer.set(data, alignedOffset);

    // Copy existing section headers to new location
    const oldSectionHeaders = buffer.slice(shoff, shoff + elfData.shnum * shdrSize);
    newBuffer.set(oldSectionHeaders, newShoff);

    // Add new section header
    const newShdrOffset = newShoff + elfData.shnum * shdrSize;
    const view = new DataView(newBuffer.buffer);

    // For simplicity, we'll add the name to string table later
    // For now, use name index 0 (null name)
    if (is64Bit) {
      view.setUint32(newShdrOffset, 0, littleEndian); // sh_name
      view.setUint32(newShdrOffset + 4, SHT_PROGBITS, littleEndian); // sh_type
      view.setBigUint64(newShdrOffset + 8, BigInt(flags), littleEndian); // sh_flags
      view.setBigUint64(newShdrOffset + 16, 0n, littleEndian); // sh_addr
      view.setBigUint64(newShdrOffset + 24, BigInt(alignedOffset), littleEndian); // sh_offset
      view.setBigUint64(newShdrOffset + 32, BigInt(data.length), littleEndian); // sh_size
      view.setUint32(newShdrOffset + 40, 0, littleEndian); // sh_link
      view.setUint32(newShdrOffset + 44, 0, littleEndian); // sh_info
      view.setBigUint64(newShdrOffset + 48, 16n, littleEndian); // sh_addralign
      view.setBigUint64(newShdrOffset + 56, 0n, littleEndian); // sh_entsize
    } else {
      view.setUint32(newShdrOffset, 0, littleEndian); // sh_name
      view.setUint32(newShdrOffset + 4, SHT_PROGBITS, littleEndian); // sh_type
      view.setUint32(newShdrOffset + 8, flags, littleEndian); // sh_flags
      view.setUint32(newShdrOffset + 12, 0, littleEndian); // sh_addr
      view.setUint32(newShdrOffset + 16, alignedOffset, littleEndian); // sh_offset
      view.setUint32(newShdrOffset + 20, data.length, littleEndian); // sh_size
      view.setUint32(newShdrOffset + 24, 0, littleEndian); // sh_link
      view.setUint32(newShdrOffset + 28, 0, littleEndian); // sh_info
      view.setUint32(newShdrOffset + 32, 16, littleEndian); // sh_addralign
      view.setUint32(newShdrOffset + 36, 0, littleEndian); // sh_entsize
    }

    // Update ELF header
    if (is64Bit) {
      view.setBigUint64(40, BigInt(newShoff), littleEndian); // e_shoff
      view.setUint16(60, elfData.shnum + 1, littleEndian); // e_shnum
    } else {
      view.setUint32(32, newShoff, littleEndian); // e_shoff
      view.setUint16(48, elfData.shnum + 1, littleEndian); // e_shnum
    }

    return { success: true, data: newBuffer };
  } catch (error) {
    return {
      success: false,
      error: `Failed to add section: ${error instanceof Error ? error.message : String(error)}`,
    };
  }
}

/**
 * Update the entry point of an ELF file
 */
export function updateEntryPoint(
  buffer: Uint8Array,
  newEntryPoint: number,
  elfData: ELFData
): Result<Uint8Array, string> {
  try {
    const newBuffer = new Uint8Array(buffer);
    const view = new DataView(newBuffer.buffer);
    const is64Bit = elfData.elfClass === 64;
    const littleEndian = elfData.dataEncoding === "little";

    if (is64Bit) {
      view.setBigUint64(24, BigInt(newEntryPoint), littleEndian);
    } else {
      view.setUint32(24, newEntryPoint, littleEndian);
    }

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
 * Check if a buffer is a valid ELF file
 */
export function isELF(buffer: Uint8Array): boolean {
  if (buffer.length < 16) {
    return false;
  }

  for (let i = 0; i < 4; i++) {
    if (buffer[i] !== ELF_MAGIC[i]) {
      return false;
    }
  }

  return true;
}

// =============================================================================
// Exports
// =============================================================================

export const ELF_CONSTANTS = {
  ELF_MAGIC,
  ELFCLASS32,
  ELFCLASS64,
  ELFDATA2LSB,
  ELFDATA2MSB,
  ET_EXEC,
  ET_DYN,
  EM_386,
  EM_X86_64,
  EM_ARM,
  EM_AARCH64,
  SHT_PROGBITS,
  SHT_NOTE,
  SHF_WRITE,
  SHF_ALLOC,
  SHF_EXECINSTR,
  PT_LOAD,
  PT_NOTE,
} as const;
