/**
 * Binary Fixture Generators
 *
 * Creates minimal valid PE, ELF, and Mach-O binaries for testing parsers.
 * These are the smallest possible valid executables that pass format detection.
 */

// =============================================================================
// PE (Windows) Minimal Binary Generator
// =============================================================================

/**
 * Generate a minimal valid PE x64 executable.
 *
 * Structure:
 * - DOS Header (64 bytes)
 * - DOS Stub ("This program cannot be run in DOS mode")
 * - PE Signature (4 bytes)
 * - COFF Header (20 bytes)
 * - Optional Header PE32+ (240 bytes)
 * - Section Headers
 * - Section Data (.text with minimal code)
 */
export function generateMinimalPE64(): Uint8Array {
  const buffer = new ArrayBuffer(512); // Minimal size
  const view = new DataView(buffer);
  const bytes = new Uint8Array(buffer);

  // DOS Header (64 bytes)
  view.setUint16(0, 0x5a4d, true); // e_magic: "MZ"
  view.setUint16(2, 0x0090, true); // e_cblp: bytes on last page
  view.setUint16(4, 0x0003, true); // e_cp: pages in file
  view.setUint16(6, 0x0000, true); // e_crlc: relocations
  view.setUint16(8, 0x0004, true); // e_cparhdr: size of header in paragraphs
  view.setUint16(10, 0x0000, true); // e_minalloc
  view.setUint16(12, 0xffff, true); // e_maxalloc
  view.setUint16(14, 0x0000, true); // e_ss
  view.setUint16(16, 0x00b8, true); // e_sp
  view.setUint16(18, 0x0000, true); // e_csum
  view.setUint16(20, 0x0000, true); // e_ip
  view.setUint16(22, 0x0000, true); // e_cs
  view.setUint16(24, 0x0040, true); // e_lfarlc
  view.setUint16(26, 0x0000, true); // e_ovno
  // Reserved words (8 bytes)
  view.setUint16(36, 0x0000, true); // e_oemid
  view.setUint16(38, 0x0000, true); // e_oeminfo
  // Reserved words (20 bytes)
  view.setUint32(60, 0x80, true); // e_lfanew: offset to PE header (128)

  // DOS Stub (optional, minimal)
  // Skip for now - just padding

  // PE Signature at offset 0x80
  const peOffset = 0x80;
  view.setUint32(peOffset, 0x00004550, true); // "PE\0\0"

  // COFF File Header (20 bytes) at offset 0x84
  const coffOffset = peOffset + 4;
  view.setUint16(coffOffset, 0x8664, true); // Machine: AMD64
  view.setUint16(coffOffset + 2, 1, true); // NumberOfSections: 1
  view.setUint32(coffOffset + 4, 0, true); // TimeDateStamp
  view.setUint32(coffOffset + 8, 0, true); // PointerToSymbolTable
  view.setUint32(coffOffset + 12, 0, true); // NumberOfSymbols
  view.setUint16(coffOffset + 16, 240, true); // SizeOfOptionalHeader (PE32+)
  view.setUint16(coffOffset + 18, 0x0022, true); // Characteristics: EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

  // Optional Header PE32+ (240 bytes) at offset 0x98
  const optOffset = coffOffset + 20;
  view.setUint16(optOffset, 0x020b, true); // Magic: PE32+
  view.setUint8(optOffset + 2, 14); // MajorLinkerVersion
  view.setUint8(optOffset + 3, 0); // MinorLinkerVersion
  view.setUint32(optOffset + 4, 0x200, true); // SizeOfCode
  view.setUint32(optOffset + 8, 0, true); // SizeOfInitializedData
  view.setUint32(optOffset + 12, 0, true); // SizeOfUninitializedData
  view.setUint32(optOffset + 16, 0x1000, true); // AddressOfEntryPoint (RVA)
  view.setUint32(optOffset + 20, 0x1000, true); // BaseOfCode

  // PE32+ specific (64-bit ImageBase)
  view.setBigUint64(optOffset + 24, 0x140000000n, true); // ImageBase
  view.setUint32(optOffset + 32, 0x1000, true); // SectionAlignment
  view.setUint32(optOffset + 36, 0x200, true); // FileAlignment
  view.setUint16(optOffset + 40, 6, true); // MajorOperatingSystemVersion
  view.setUint16(optOffset + 42, 0, true); // MinorOperatingSystemVersion
  view.setUint16(optOffset + 44, 0, true); // MajorImageVersion
  view.setUint16(optOffset + 46, 0, true); // MinorImageVersion
  view.setUint16(optOffset + 48, 6, true); // MajorSubsystemVersion
  view.setUint16(optOffset + 50, 0, true); // MinorSubsystemVersion
  view.setUint32(optOffset + 52, 0, true); // Win32VersionValue
  view.setUint32(optOffset + 56, 0x3000, true); // SizeOfImage
  view.setUint32(optOffset + 60, 0x200, true); // SizeOfHeaders
  view.setUint32(optOffset + 64, 0, true); // CheckSum
  view.setUint16(optOffset + 68, 3, true); // Subsystem: CONSOLE
  view.setUint16(optOffset + 70, 0x8160, true); // DllCharacteristics: NX_COMPAT | DYNAMIC_BASE | TERMINAL_SERVER_AWARE
  view.setBigUint64(optOffset + 72, 0x100000n, true); // SizeOfStackReserve
  view.setBigUint64(optOffset + 80, 0x1000n, true); // SizeOfStackCommit
  view.setBigUint64(optOffset + 88, 0x100000n, true); // SizeOfHeapReserve
  view.setBigUint64(optOffset + 96, 0x1000n, true); // SizeOfHeapCommit
  view.setUint32(optOffset + 104, 0, true); // LoaderFlags
  view.setUint32(optOffset + 108, 16, true); // NumberOfRvaAndSizes

  // Data directories (16 * 8 = 128 bytes) - all zeros for minimal PE

  // Section Header (.text) at offset 0x188 (after optional header)
  const sectOffset = optOffset + 240;
  // Name: ".text\0\0\0"
  bytes[sectOffset] = 0x2e; // '.'
  bytes[sectOffset + 1] = 0x74; // 't'
  bytes[sectOffset + 2] = 0x65; // 'e'
  bytes[sectOffset + 3] = 0x78; // 'x'
  bytes[sectOffset + 4] = 0x74; // 't'
  view.setUint32(sectOffset + 8, 0x10, true); // VirtualSize
  view.setUint32(sectOffset + 12, 0x1000, true); // VirtualAddress
  view.setUint32(sectOffset + 16, 0x200, true); // SizeOfRawData
  view.setUint32(sectOffset + 20, 0x200, true); // PointerToRawData
  view.setUint32(sectOffset + 24, 0, true); // PointerToRelocations
  view.setUint32(sectOffset + 28, 0, true); // PointerToLinenumbers
  view.setUint16(sectOffset + 32, 0, true); // NumberOfRelocations
  view.setUint16(sectOffset + 34, 0, true); // NumberOfLinenumbers
  view.setUint32(sectOffset + 36, 0x60000020, true); // Characteristics: CODE | EXECUTE | READ

  // Minimal code at section data offset 0x200
  // Just a RET instruction (0xC3) for x64
  bytes[0x200] = 0xc3; // ret

  return bytes;
}

/**
 * Generate a minimal valid PE x86 (32-bit) executable.
 */
export function generateMinimalPE32(): Uint8Array {
  const buffer = new ArrayBuffer(512);
  const view = new DataView(buffer);
  const bytes = new Uint8Array(buffer);

  // DOS Header
  view.setUint16(0, 0x5a4d, true); // "MZ"
  view.setUint32(60, 0x80, true); // e_lfanew

  // PE Signature at offset 0x80
  const peOffset = 0x80;
  view.setUint32(peOffset, 0x00004550, true); // "PE\0\0"

  // COFF Header
  const coffOffset = peOffset + 4;
  view.setUint16(coffOffset, 0x014c, true); // Machine: i386
  view.setUint16(coffOffset + 2, 1, true); // NumberOfSections
  view.setUint16(coffOffset + 16, 224, true); // SizeOfOptionalHeader (PE32)
  view.setUint16(coffOffset + 18, 0x0103, true); // Characteristics

  // Optional Header PE32
  const optOffset = coffOffset + 20;
  view.setUint16(optOffset, 0x010b, true); // Magic: PE32
  view.setUint32(optOffset + 16, 0x1000, true); // AddressOfEntryPoint
  view.setUint32(optOffset + 28, 0x400000, true); // ImageBase (32-bit)
  view.setUint32(optOffset + 32, 0x1000, true); // SectionAlignment
  view.setUint32(optOffset + 36, 0x200, true); // FileAlignment
  view.setUint32(optOffset + 56, 0x3000, true); // SizeOfImage
  view.setUint32(optOffset + 60, 0x200, true); // SizeOfHeaders
  view.setUint16(optOffset + 68, 3, true); // Subsystem: CONSOLE
  view.setUint32(optOffset + 92, 16, true); // NumberOfRvaAndSizes

  // Section Header (.text)
  const sectOffset = optOffset + 224;
  bytes[sectOffset] = 0x2e;
  bytes[sectOffset + 1] = 0x74;
  bytes[sectOffset + 2] = 0x65;
  bytes[sectOffset + 3] = 0x78;
  bytes[sectOffset + 4] = 0x74;
  view.setUint32(sectOffset + 8, 0x10, true); // VirtualSize
  view.setUint32(sectOffset + 12, 0x1000, true); // VirtualAddress
  view.setUint32(sectOffset + 16, 0x200, true); // SizeOfRawData
  view.setUint32(sectOffset + 20, 0x200, true); // PointerToRawData
  view.setUint32(sectOffset + 36, 0x60000020, true); // Characteristics

  // Minimal code
  bytes[0x200] = 0xc3; // ret

  return bytes;
}

// =============================================================================
// ELF (Linux) Minimal Binary Generator
// =============================================================================

/**
 * Generate a minimal valid ELF x64 executable.
 *
 * Structure:
 * - ELF Header (64 bytes)
 * - Program Header (56 bytes)
 * - Section Headers (optional but included)
 * - Code segment
 */
export function generateMinimalELF64(): Uint8Array {
  const buffer = new ArrayBuffer(256);
  const view = new DataView(buffer);
  const bytes = new Uint8Array(buffer);

  // ELF Header (64 bytes)
  bytes[0] = 0x7f; // ELF magic
  bytes[1] = 0x45; // 'E'
  bytes[2] = 0x4c; // 'L'
  bytes[3] = 0x46; // 'F'
  bytes[4] = 2; // ELFCLASS64
  bytes[5] = 1; // ELFDATA2LSB (little endian)
  bytes[6] = 1; // EV_CURRENT
  bytes[7] = 0; // ELFOSABI_NONE

  view.setUint16(16, 2, true); // e_type: ET_EXEC
  view.setUint16(18, 62, true); // e_machine: EM_X86_64
  view.setUint32(20, 1, true); // e_version: EV_CURRENT
  view.setBigUint64(24, 0x401000n, true); // e_entry: entry point
  view.setBigUint64(32, 64n, true); // e_phoff: program header offset
  view.setBigUint64(40, 120n, true); // e_shoff: section header offset
  view.setUint32(48, 0, true); // e_flags
  view.setUint16(52, 64, true); // e_ehsize: ELF header size
  view.setUint16(54, 56, true); // e_phentsize: program header entry size
  view.setUint16(56, 1, true); // e_phnum: number of program headers
  view.setUint16(58, 64, true); // e_shentsize: section header entry size
  view.setUint16(60, 2, true); // e_shnum: number of section headers
  view.setUint16(62, 1, true); // e_shstrndx: section name string table index

  // Program Header (56 bytes) at offset 64
  const phOffset = 64;
  view.setUint32(phOffset, 1, true); // p_type: PT_LOAD
  view.setUint32(phOffset + 4, 5, true); // p_flags: PF_R | PF_X
  view.setBigUint64(phOffset + 8, 0n, true); // p_offset: file offset
  view.setBigUint64(phOffset + 16, 0x400000n, true); // p_vaddr: virtual address
  view.setBigUint64(phOffset + 24, 0x400000n, true); // p_paddr: physical address
  view.setBigUint64(phOffset + 32, 256n, true); // p_filesz: size in file
  view.setBigUint64(phOffset + 40, 256n, true); // p_memsz: size in memory
  view.setBigUint64(phOffset + 48, 0x1000n, true); // p_align: alignment

  // Section Header 0 (NULL) at offset 120
  // All zeros (default)

  // Section Header 1 (.shstrtab) at offset 184
  const shOffset1 = 184;
  view.setUint32(shOffset1, 1, true); // sh_name: offset in string table
  view.setUint32(shOffset1 + 4, 3, true); // sh_type: SHT_STRTAB
  view.setBigUint64(shOffset1 + 8, 0n, true); // sh_flags
  view.setBigUint64(shOffset1 + 16, 0n, true); // sh_addr
  view.setBigUint64(shOffset1 + 24, 248n, true); // sh_offset: string table location
  view.setBigUint64(shOffset1 + 32, 8n, true); // sh_size
  view.setUint32(shOffset1 + 40, 0, true); // sh_link
  view.setUint32(shOffset1 + 44, 0, true); // sh_info
  view.setBigUint64(shOffset1 + 48, 1n, true); // sh_addralign
  view.setBigUint64(shOffset1 + 56, 0n, true); // sh_entsize

  // String table at offset 248: "\0.shstrtab\0"
  bytes[248] = 0; // null
  bytes[249] = 0x2e; // '.'
  bytes[250] = 0x73; // 's'
  bytes[251] = 0x68; // 'h'
  bytes[252] = 0x73; // 's'
  bytes[253] = 0x74; // 't'
  bytes[254] = 0x72; // 'r'
  bytes[255] = 0; // null

  return bytes;
}

/**
 * Generate a minimal valid ELF x86 (32-bit) executable.
 */
export function generateMinimalELF32(): Uint8Array {
  const buffer = new ArrayBuffer(128);
  const view = new DataView(buffer);
  const bytes = new Uint8Array(buffer);

  // ELF Header (52 bytes for 32-bit)
  bytes[0] = 0x7f;
  bytes[1] = 0x45;
  bytes[2] = 0x4c;
  bytes[3] = 0x46;
  bytes[4] = 1; // ELFCLASS32
  bytes[5] = 1; // ELFDATA2LSB
  bytes[6] = 1; // EV_CURRENT

  view.setUint16(16, 2, true); // e_type: ET_EXEC
  view.setUint16(18, 3, true); // e_machine: EM_386
  view.setUint32(20, 1, true); // e_version
  view.setUint32(24, 0x08048000, true); // e_entry
  view.setUint32(28, 52, true); // e_phoff
  view.setUint32(32, 84, true); // e_shoff
  view.setUint32(36, 0, true); // e_flags
  view.setUint16(40, 52, true); // e_ehsize
  view.setUint16(42, 32, true); // e_phentsize
  view.setUint16(44, 1, true); // e_phnum
  view.setUint16(46, 40, true); // e_shentsize
  view.setUint16(48, 1, true); // e_shnum
  view.setUint16(50, 0, true); // e_shstrndx

  // Program Header (32 bytes) at offset 52
  view.setUint32(52, 1, true); // p_type: PT_LOAD
  view.setUint32(56, 0, true); // p_offset
  view.setUint32(60, 0x08048000, true); // p_vaddr
  view.setUint32(64, 0x08048000, true); // p_paddr
  view.setUint32(68, 128, true); // p_filesz
  view.setUint32(72, 128, true); // p_memsz
  view.setUint32(76, 5, true); // p_flags: PF_R | PF_X
  view.setUint32(80, 0x1000, true); // p_align

  // Section Header (NULL) at offset 84
  // All zeros

  return bytes;
}

// =============================================================================
// Mach-O (macOS) Minimal Binary Generator
// =============================================================================

/**
 * Generate a minimal valid Mach-O x64 executable.
 *
 * Structure:
 * - Mach Header (32 bytes for 64-bit)
 * - Load Commands
 * - Segment data
 */
export function generateMinimalMachO64(): Uint8Array {
  const buffer = new ArrayBuffer(512);
  const view = new DataView(buffer);
  const bytes = new Uint8Array(buffer);

  // Mach Header (32 bytes)
  view.setUint32(0, 0xfeedfacf, true); // magic: MH_MAGIC_64
  view.setInt32(4, 0x01000007, true); // cputype: CPU_TYPE_X86_64
  view.setInt32(8, 0x00000003, true); // cpusubtype: CPU_SUBTYPE_X86_64_ALL
  view.setUint32(12, 2, true); // filetype: MH_EXECUTE
  view.setUint32(16, 2, true); // ncmds: 2 load commands
  view.setUint32(20, 152, true); // sizeofcmds
  view.setUint32(24, 0x00200085, true); // flags: NOUNDEFS | DYLDLINK | TWOLEVEL | PIE

  // Load Command 1: LC_SEGMENT_64 (__TEXT) at offset 32
  const seg1Offset = 32;
  view.setUint32(seg1Offset, 0x19, true); // cmd: LC_SEGMENT_64
  view.setUint32(seg1Offset + 4, 72, true); // cmdsize

  // Segment name "__TEXT" (16 bytes)
  bytes[seg1Offset + 8] = 0x5f; // '_'
  bytes[seg1Offset + 9] = 0x5f; // '_'
  bytes[seg1Offset + 10] = 0x54; // 'T'
  bytes[seg1Offset + 11] = 0x45; // 'E'
  bytes[seg1Offset + 12] = 0x58; // 'X'
  bytes[seg1Offset + 13] = 0x54; // 'T'

  view.setBigUint64(seg1Offset + 24, 0x100000000n, true); // vmaddr
  view.setBigUint64(seg1Offset + 32, 0x1000n, true); // vmsize
  view.setBigUint64(seg1Offset + 40, 0n, true); // fileoff
  view.setBigUint64(seg1Offset + 48, 512n, true); // filesize
  view.setInt32(seg1Offset + 56, 7, true); // maxprot: rwx
  view.setInt32(seg1Offset + 60, 5, true); // initprot: r-x
  view.setUint32(seg1Offset + 64, 0, true); // nsects
  view.setUint32(seg1Offset + 68, 0, true); // flags

  // Load Command 2: LC_MAIN at offset 104
  const lcMainOffset = seg1Offset + 72;
  view.setUint32(lcMainOffset, 0x80000028, true); // cmd: LC_MAIN
  view.setUint32(lcMainOffset + 4, 24, true); // cmdsize
  view.setBigUint64(lcMainOffset + 8, 0x100n, true); // entryoff (relative to __TEXT)
  view.setBigUint64(lcMainOffset + 16, 0n, true); // stacksize

  // Minimal code at offset 256
  bytes[0x100] = 0xc3; // ret

  return bytes;
}

/**
 * Generate a minimal valid Mach-O ARM64 executable.
 */
export function generateMinimalMachOARM64(): Uint8Array {
  const buffer = new ArrayBuffer(512);
  const view = new DataView(buffer);
  const bytes = new Uint8Array(buffer);

  // Mach Header
  view.setUint32(0, 0xfeedfacf, true); // magic: MH_MAGIC_64
  view.setInt32(4, 0x0100000c, true); // cputype: CPU_TYPE_ARM64
  view.setInt32(8, 0x00000000, true); // cpusubtype: CPU_SUBTYPE_ARM64_ALL
  view.setUint32(12, 2, true); // filetype: MH_EXECUTE
  view.setUint32(16, 2, true); // ncmds
  view.setUint32(20, 152, true); // sizeofcmds
  view.setUint32(24, 0x00200085, true); // flags

  // Load Command 1: LC_SEGMENT_64
  const seg1Offset = 32;
  view.setUint32(seg1Offset, 0x19, true);
  view.setUint32(seg1Offset + 4, 72, true);
  bytes[seg1Offset + 8] = 0x5f;
  bytes[seg1Offset + 9] = 0x5f;
  bytes[seg1Offset + 10] = 0x54;
  bytes[seg1Offset + 11] = 0x45;
  bytes[seg1Offset + 12] = 0x58;
  bytes[seg1Offset + 13] = 0x54;
  view.setBigUint64(seg1Offset + 24, 0x100000000n, true);
  view.setBigUint64(seg1Offset + 32, 0x1000n, true);
  view.setBigUint64(seg1Offset + 40, 0n, true);
  view.setBigUint64(seg1Offset + 48, 512n, true);
  view.setInt32(seg1Offset + 56, 7, true);
  view.setInt32(seg1Offset + 60, 5, true);
  view.setUint32(seg1Offset + 64, 0, true);
  view.setUint32(seg1Offset + 68, 0, true);

  // Load Command 2: LC_MAIN
  const lcMainOffset = seg1Offset + 72;
  view.setUint32(lcMainOffset, 0x80000028, true);
  view.setUint32(lcMainOffset + 4, 24, true);
  view.setBigUint64(lcMainOffset + 8, 0x100n, true);
  view.setBigUint64(lcMainOffset + 16, 0n, true);

  // ARM64 RET instruction at offset 256
  view.setUint32(0x100, 0xd65f03c0, true); // ret

  return bytes;
}

// =============================================================================
// Invalid/Edge Case Generators
// =============================================================================

/**
 * Generate an empty buffer (should fail all format checks)
 */
export function generateEmptyBuffer(): Uint8Array {
  return new Uint8Array(0);
}

/**
 * Generate a buffer too small for any format
 */
export function generateTinyBuffer(): Uint8Array {
  return new Uint8Array([0x00, 0x01, 0x02]);
}

/**
 * Generate a buffer with invalid magic bytes
 */
export function generateInvalidMagic(): Uint8Array {
  return new Uint8Array([0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x00, 0x00, 0x00]);
}

/**
 * Generate a PE with truncated headers (valid magic but incomplete)
 */
export function generateTruncatedPE(): Uint8Array {
  const buffer = new ArrayBuffer(100);
  const view = new DataView(buffer);
  view.setUint16(0, 0x5a4d, true); // "MZ"
  view.setUint32(60, 0x80, true); // e_lfanew points beyond buffer
  return new Uint8Array(buffer);
}

/**
 * Generate an ELF with truncated headers
 */
export function generateTruncatedELF(): Uint8Array {
  const bytes = new Uint8Array(20);
  bytes[0] = 0x7f;
  bytes[1] = 0x45;
  bytes[2] = 0x4c;
  bytes[3] = 0x46;
  bytes[4] = 2; // ELFCLASS64
  bytes[5] = 1; // ELFDATA2LSB
  // Missing the rest of the header
  return bytes;
}

/**
 * Generate a Mach-O with truncated headers
 */
export function generateTruncatedMachO(): Uint8Array {
  const buffer = new ArrayBuffer(20);
  const view = new DataView(buffer);
  view.setUint32(0, 0xfeedfacf, true); // MH_MAGIC_64
  // Missing rest of header
  return new Uint8Array(buffer);
}

/**
 * Generate a Fat/Universal Mach-O binary (should be detected but not parsed)
 */
export function generateFatMachO(): Uint8Array {
  const buffer = new ArrayBuffer(64);
  const view = new DataView(buffer);
  view.setUint32(0, 0xcafebabe, false); // FAT_MAGIC (big endian)
  view.setUint32(4, 2, false); // nfat_arch: 2 architectures
  // Rest would be fat_arch structures
  return new Uint8Array(buffer);
}

// =============================================================================
// Export All Generators
// =============================================================================

export const BinaryGenerators = {
  // Valid binaries
  pe64: generateMinimalPE64,
  pe32: generateMinimalPE32,
  elf64: generateMinimalELF64,
  elf32: generateMinimalELF32,
  macho64: generateMinimalMachO64,
  machoArm64: generateMinimalMachOARM64,

  // Invalid/edge cases
  empty: generateEmptyBuffer,
  tiny: generateTinyBuffer,
  invalidMagic: generateInvalidMagic,
  truncatedPE: generateTruncatedPE,
  truncatedELF: generateTruncatedELF,
  truncatedMachO: generateTruncatedMachO,
  fatMachO: generateFatMachO,
};
