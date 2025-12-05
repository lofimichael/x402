/**
 * Mach-O Parser
 *
 * Parses macOS/iOS Mach-O executables for x402 protection.
 */

import type {
  ParsedExecutable,
  ExecutableSection,
  MachOData,
  Result,
} from "@x402-protect/core";

// =============================================================================
// Mach-O Constants
// =============================================================================

/** Mach-O magic numbers */
const MH_MAGIC = 0xfeedface; // 32-bit
const MH_CIGAM = 0xcefaedfe; // 32-bit, byte-swapped
const MH_MAGIC_64 = 0xfeedfacf; // 64-bit
const MH_CIGAM_64 = 0xcffaedfe; // 64-bit, byte-swapped

/** CPU types */
const CPU_TYPE_X86 = 0x00000007;
const CPU_TYPE_X86_64 = 0x01000007;
const CPU_TYPE_ARM = 0x0000000c;
const CPU_TYPE_ARM64 = 0x0100000c;

/** File types */
const MH_EXECUTE = 0x2;
const MH_DYLIB = 0x6;
const MH_BUNDLE = 0x8;

/** Load command types */
const LC_SEGMENT = 0x1;
const LC_SEGMENT_64 = 0x19;
const LC_MAIN = 0x80000028;
const LC_UNIXTHREAD = 0x5;
const LC_CODE_SIGNATURE = 0x1d;

/** Segment protection flags */
const VM_PROT_READ = 0x1;
const VM_PROT_WRITE = 0x2;
const VM_PROT_EXECUTE = 0x4;

/** Header sizes */
const MACH_HEADER_SIZE = 28; // 32-bit
const MACH_HEADER_64_SIZE = 32; // 64-bit

// =============================================================================
// Mach-O Parser Implementation
// =============================================================================

/**
 * Parse a Mach-O executable file
 */
export function parseMachO(buffer: Uint8Array): Result<ParsedExecutable, string> {
  try {
    const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);

    // Check magic and determine endianness
    const magic = view.getUint32(0, true); // Try little-endian first
    let is64Bit: boolean;
    let littleEndian: boolean;

    switch (magic) {
      case MH_MAGIC:
        is64Bit = false;
        littleEndian = true;
        break;
      case MH_CIGAM:
        is64Bit = false;
        littleEndian = false;
        break;
      case MH_MAGIC_64:
        is64Bit = true;
        littleEndian = true;
        break;
      case MH_CIGAM_64:
        is64Bit = true;
        littleEndian = false;
        break;
      default:
        return { success: false, error: `Invalid Mach-O magic: 0x${magic.toString(16)}` };
    }

    // Parse header
    const headerSize = is64Bit ? MACH_HEADER_64_SIZE : MACH_HEADER_SIZE;
    const cpuType = view.getInt32(4, littleEndian);
    const cpuSubtype = view.getInt32(8, littleEndian);
    const fileType = view.getUint32(12, littleEndian);
    const ncmds = view.getUint32(16, littleEndian);
    const sizeofcmds = view.getUint32(20, littleEndian);
    const flags = view.getUint32(24, littleEndian);

    // Determine architecture
    const architecture = getArchitecture(cpuType);

    // Build Mach-O data
    const machoData: MachOData = {
      magic,
      cpuType,
      cpuSubtype,
      fileType,
      ncmds,
      sizeofcmds,
      flags,
    };

    // Parse load commands
    const sections: ExecutableSection[] = [];
    let entryPoint = 0;
    let cmdOffset = headerSize;

    for (let i = 0; i < ncmds; i++) {
      const cmd = view.getUint32(cmdOffset, littleEndian);
      const cmdsize = view.getUint32(cmdOffset + 4, littleEndian);

      if (cmd === LC_SEGMENT_64 || cmd === LC_SEGMENT) {
        const parsed = parseSegment(view, cmdOffset, cmd === LC_SEGMENT_64, littleEndian);
        sections.push(...parsed.sections);
      } else if (cmd === LC_MAIN) {
        // Entry point offset (relative to __TEXT segment)
        const entryoff = is64Bit
          ? Number(view.getBigUint64(cmdOffset + 8, littleEndian))
          : view.getUint32(cmdOffset + 8, littleEndian);
        entryPoint = entryoff;
      } else if (cmd === LC_UNIXTHREAD) {
        // Older entry point mechanism
        // The entry point is in the thread state structure
        // This is complex and varies by architecture
        // For simplicity, we'll try to find it in __TEXT,__text section
      }

      cmdOffset += cmdsize;
    }

    // If no LC_MAIN, try to find entry in __TEXT,__text
    if (entryPoint === 0) {
      const textSection = sections.find((s) => s.name === "__TEXT,__text");
      if (textSection) {
        entryPoint = textSection.fileOffset;
      }
    }

    return {
      success: true,
      data: {
        format: "macho",
        entryPoint,
        architecture,
        sections,
        buffer,
        formatData: machoData,
      },
    };
  } catch (error) {
    return {
      success: false,
      error: `Mach-O parsing error: ${error instanceof Error ? error.message : String(error)}`,
    };
  }
}

/**
 * Parse a segment load command
 */
function parseSegment(
  view: DataView,
  offset: number,
  is64Bit: boolean,
  littleEndian: boolean
): { sections: ExecutableSection[] } {
  const sections: ExecutableSection[] = [];

  // Read segment name (16 bytes)
  const segname = readFixedString(view, offset + 8, 16);

  // Get segment info
  let vmaddr: number;
  let vmsize: number;
  let fileoff: number;
  let filesize: number;
  let nsects: number;
  let sectOffset: number;

  if (is64Bit) {
    vmaddr = Number(view.getBigUint64(offset + 24, littleEndian));
    vmsize = Number(view.getBigUint64(offset + 32, littleEndian));
    fileoff = Number(view.getBigUint64(offset + 40, littleEndian));
    filesize = Number(view.getBigUint64(offset + 48, littleEndian));
    nsects = view.getUint32(offset + 64, littleEndian);
    sectOffset = offset + 72;
  } else {
    vmaddr = view.getUint32(offset + 24, littleEndian);
    vmsize = view.getUint32(offset + 28, littleEndian);
    fileoff = view.getUint32(offset + 32, littleEndian);
    filesize = view.getUint32(offset + 36, littleEndian);
    nsects = view.getUint32(offset + 48, littleEndian);
    sectOffset = offset + 56;
  }

  // Parse sections within segment
  const sectSize = is64Bit ? 80 : 68;

  for (let i = 0; i < nsects; i++) {
    const sectname = readFixedString(view, sectOffset, 16);
    const segname2 = readFixedString(view, sectOffset + 16, 16);

    let addr: number;
    let size: number;
    let offset2: number;
    let flags: number;

    if (is64Bit) {
      addr = Number(view.getBigUint64(sectOffset + 32, littleEndian));
      size = Number(view.getBigUint64(sectOffset + 40, littleEndian));
      offset2 = view.getUint32(sectOffset + 48, littleEndian);
      flags = view.getUint32(sectOffset + 64, littleEndian);
    } else {
      addr = view.getUint32(sectOffset + 32, littleEndian);
      size = view.getUint32(sectOffset + 36, littleEndian);
      offset2 = view.getUint32(sectOffset + 40, littleEndian);
      flags = view.getUint32(sectOffset + 52, littleEndian);
    }

    sections.push({
      name: `${segname2},${sectname}`,
      virtualAddress: addr,
      virtualSize: size,
      fileOffset: offset2,
      fileSize: size,
      flags,
    });

    sectOffset += sectSize;
  }

  // Also add the segment itself as a pseudo-section
  sections.push({
    name: segname,
    virtualAddress: vmaddr,
    virtualSize: vmsize,
    fileOffset: fileoff,
    fileSize: filesize,
    flags: 0,
  });

  return { sections };
}

/**
 * Read a fixed-length string from DataView
 */
function readFixedString(view: DataView, offset: number, length: number): string {
  const bytes = new Uint8Array(length);
  for (let i = 0; i < length; i++) {
    bytes[i] = view.getUint8(offset + i);
  }
  // Find null terminator
  let end = 0;
  while (end < length && bytes[end] !== 0) {
    end++;
  }
  return new TextDecoder("utf-8").decode(bytes.slice(0, end));
}

/**
 * Get architecture name from CPU type
 */
function getArchitecture(cpuType: number): string {
  switch (cpuType) {
    case CPU_TYPE_X86_64:
      return "x64";
    case CPU_TYPE_X86:
      return "x86";
    case CPU_TYPE_ARM64:
      return "arm64";
    case CPU_TYPE_ARM:
      return "arm";
    default:
      return `unknown-${cpuType.toString(16)}`;
  }
}

// =============================================================================
// Mach-O Modification Functions
// =============================================================================

/**
 * Add a new section to a Mach-O file
 *
 * Note: Mach-O modification is complex due to code signing requirements.
 * Any modification invalidates the code signature, so the binary must be
 * re-signed after modification.
 */
export function addSection(
  parsed: ParsedExecutable,
  segmentName: string,
  sectionName: string,
  data: Uint8Array
): Result<Uint8Array, string> {
  if (parsed.format !== "macho") {
    return { success: false, error: "Not a Mach-O file" };
  }

  // Mach-O modification is significantly more complex than PE/ELF
  // For a proper implementation, we would need to:
  // 1. Find or create the target segment
  // 2. Add section header
  // 3. Update segment vmsize and filesize
  // 4. Shift all subsequent data
  // 5. Update all offsets in load commands
  // 6. Recalculate linkedit data
  // 7. Remove and regenerate code signature

  // For the initial implementation, we'll use an overlay approach:
  // Append data after the file and add a custom section pointing to it

  return {
    success: false,
    error:
      "Mach-O section addition requires code re-signing. Use codesign after modification.",
  };
}

/**
 * Append data to a Mach-O file (simpler than adding a section)
 */
export function appendData(
  buffer: Uint8Array,
  data: Uint8Array
): { buffer: Uint8Array; offset: number } {
  const alignedOffset = alignUp(buffer.length, 16);
  const newBuffer = new Uint8Array(alignedOffset + data.length);
  newBuffer.set(buffer);
  newBuffer.set(data, alignedOffset);
  return { buffer: newBuffer, offset: alignedOffset };
}

/**
 * Remove code signature from Mach-O (allows modification)
 */
export function removeCodeSignature(
  parsed: ParsedExecutable
): Result<Uint8Array, string> {
  if (parsed.format !== "macho") {
    return { success: false, error: "Not a Mach-O file" };
  }

  const machoData = parsed.formatData as MachOData;
  const buffer = parsed.buffer;
  const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);

  const is64Bit =
    machoData.magic === MH_MAGIC_64 || machoData.magic === MH_CIGAM_64;
  const littleEndian =
    machoData.magic === MH_MAGIC || machoData.magic === MH_MAGIC_64;
  const headerSize = is64Bit ? MACH_HEADER_64_SIZE : MACH_HEADER_SIZE;

  try {
    // Find LC_CODE_SIGNATURE and remove it
    let cmdOffset = headerSize;
    let codeSignOffset = -1;
    let codeSignCmdSize = 0;

    for (let i = 0; i < machoData.ncmds; i++) {
      const cmd = view.getUint32(cmdOffset, littleEndian);
      const cmdsize = view.getUint32(cmdOffset + 4, littleEndian);

      if (cmd === LC_CODE_SIGNATURE) {
        codeSignOffset = cmdOffset;
        codeSignCmdSize = cmdsize;
        break;
      }

      cmdOffset += cmdsize;
    }

    if (codeSignOffset === -1) {
      // No code signature found
      return { success: true, data: buffer };
    }

    // Create new buffer without the code signature load command
    const newBuffer = new Uint8Array(buffer.length - codeSignCmdSize);
    const newView = new DataView(newBuffer.buffer);

    // Copy up to the code signature command
    newBuffer.set(buffer.slice(0, codeSignOffset));

    // Copy after the code signature command
    const afterCodeSign = codeSignOffset + codeSignCmdSize;
    newBuffer.set(buffer.slice(afterCodeSign), codeSignOffset);

    // Update ncmds and sizeofcmds in header
    newView.setUint32(16, machoData.ncmds - 1, littleEndian);
    newView.setUint32(20, machoData.sizeofcmds - codeSignCmdSize, littleEndian);

    return { success: true, data: newBuffer };
  } catch (error) {
    return {
      success: false,
      error: `Failed to remove code signature: ${error instanceof Error ? error.message : String(error)}`,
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
 * Check if a buffer is a valid Mach-O file
 */
export function isMachO(buffer: Uint8Array): boolean {
  if (buffer.length < 4) {
    return false;
  }

  const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
  const magic = view.getUint32(0, true);

  return (
    magic === MH_MAGIC ||
    magic === MH_CIGAM ||
    magic === MH_MAGIC_64 ||
    magic === MH_CIGAM_64
  );
}

/**
 * Check if a buffer is a fat/universal Mach-O file
 */
export function isFatMachO(buffer: Uint8Array): boolean {
  if (buffer.length < 4) {
    return false;
  }

  const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
  const magic = view.getUint32(0, false); // Big endian

  // FAT_MAGIC or FAT_MAGIC_64
  return magic === 0xcafebabe || magic === 0xcafebabf;
}

// =============================================================================
// Exports
// =============================================================================

export const MACHO_CONSTANTS = {
  MH_MAGIC,
  MH_CIGAM,
  MH_MAGIC_64,
  MH_CIGAM_64,
  CPU_TYPE_X86,
  CPU_TYPE_X86_64,
  CPU_TYPE_ARM,
  CPU_TYPE_ARM64,
  MH_EXECUTE,
  MH_DYLIB,
  MH_BUNDLE,
  LC_SEGMENT,
  LC_SEGMENT_64,
  LC_MAIN,
  LC_CODE_SIGNATURE,
  VM_PROT_READ,
  VM_PROT_WRITE,
  VM_PROT_EXECUTE,
} as const;
