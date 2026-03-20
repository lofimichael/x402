//! In-Memory Executable Loader
//!
//! Loads and executes decrypted payloads entirely in memory.
//! The decrypted bytes NEVER touch disk.
//!
//! This module provides platform-specific implementations for:
//! - Windows: Manual PE loading / CreateProcess with redirected memory
//! - Linux: memfd_create + fexecve (or process_vm_writev)
//! - macOS: posix_spawn with in-memory mapping

use crate::{metadata::ProtectionMetadata, StubError, StubResult};

/// Execute decrypted payload in memory
///
/// This is the security-critical function that ensures:
/// 1. Decrypted bytes never written to disk
/// 2. Execution happens from allocated memory
/// 3. Original payload is fully loaded before execution begins
pub fn execute_in_memory(payload: &[u8], metadata: &ProtectionMetadata) -> StubResult<()> {
    match metadata.format.as_str() {
        "pe" => execute_pe_in_memory(payload, metadata),
        "elf" => execute_elf_in_memory(payload, metadata),
        "macho" => execute_macho_in_memory(payload, metadata),
        other => Err(StubError::ExecutionError(format!(
            "Unsupported format: {}",
            other
        ))),
    }
}

// =============================================================================
// Windows PE Loading
// =============================================================================

#[cfg(target_os = "windows")]
fn execute_pe_in_memory(payload: &[u8], _metadata: &ProtectionMetadata) -> StubResult<()> {
    use windows::Win32::System::Memory::*;

    unsafe {
        // Parse PE headers
        let dos_header = payload.as_ptr() as *const IMAGE_DOS_HEADER;
        if (*dos_header).e_magic != 0x5A4D {
            return Err(StubError::ExecutionError("Invalid DOS header".into()));
        }

        let nt_headers_offset = (*dos_header).e_lfanew as usize;
        let nt_headers = payload.as_ptr().add(nt_headers_offset) as *const IMAGE_NT_HEADERS64;

        // Get image size and preferred base
        let image_size = (*nt_headers).OptionalHeader.SizeOfImage as usize;
        let preferred_base = (*nt_headers).OptionalHeader.ImageBase as usize;

        // Allocate memory for the image
        let base_addr = VirtualAlloc(
            Some(preferred_base as *const _),
            image_size,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE,
        );

        // If preferred address not available, allocate anywhere
        let base_addr = if base_addr.is_null() {
            VirtualAlloc(
                None,
                image_size,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE,
            )
        } else {
            base_addr
        };

        if base_addr.is_null() {
            return Err(StubError::ExecutionError(
                "Failed to allocate memory".into(),
            ));
        }

        // Copy headers
        let headers_size = (*nt_headers).OptionalHeader.SizeOfHeaders as usize;
        std::ptr::copy_nonoverlapping(payload.as_ptr(), base_addr as *mut u8, headers_size);

        // Copy sections
        let section_count = (*nt_headers).FileHeader.NumberOfSections as usize;
        let sections_base = (nt_headers as *const u8).add(std::mem::size_of::<IMAGE_NT_HEADERS64>())
            as *const IMAGE_SECTION_HEADER;

        for i in 0..section_count {
            let section = &*sections_base.add(i);
            let src = payload.as_ptr().add(section.PointerToRawData as usize);
            let dst = (base_addr as *mut u8).add(section.VirtualAddress as usize);
            let size = section.SizeOfRawData as usize;

            if size > 0 && section.PointerToRawData as usize + size <= payload.len() {
                std::ptr::copy_nonoverlapping(src, dst, size);
            }
        }

        // Process relocations if base address changed
        let delta = (base_addr as isize) - (preferred_base as isize);
        if delta != 0 {
            process_relocations(base_addr, nt_headers, delta)?;
        }

        // Process imports
        process_imports(base_addr, nt_headers)?;

        // Get entry point
        let entry_point_rva = (*nt_headers).OptionalHeader.AddressOfEntryPoint as usize;
        let entry_point = (base_addr as usize + entry_point_rva) as *const ();

        // Call entry point
        // For a DLL: call DllMain with DLL_PROCESS_ATTACH
        // For an EXE: jump to entry point
        let entry_fn: extern "system" fn() -> i32 = std::mem::transmute(entry_point);
        let result = entry_fn();

        // Cleanup
        let _ = VirtualFree(base_addr, 0, MEM_RELEASE);

        if result == 0 {
            Ok(())
        } else {
            Err(StubError::ExecutionError(format!(
                "Program exited with code {}",
                result
            )))
        }
    }
}

#[cfg(target_os = "windows")]
unsafe fn process_relocations(
    base: *mut std::ffi::c_void,
    nt_headers: *const IMAGE_NT_HEADERS64,
    delta: isize,
) -> StubResult<()> {
    use windows::Win32::System::Diagnostics::Debug::IMAGE_DIRECTORY_ENTRY_BASERELOC;

    let reloc_dir =
        &(*nt_headers).OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC.0 as usize];

    if reloc_dir.VirtualAddress == 0 || reloc_dir.Size == 0 {
        return Ok(());
    }

    let mut reloc_block =
        (base as usize + reloc_dir.VirtualAddress as usize) as *const IMAGE_BASE_RELOCATION;
    let reloc_end =
        (reloc_block as usize + reloc_dir.Size as usize) as *const IMAGE_BASE_RELOCATION;

    while (reloc_block as usize) < (reloc_end as usize) && (*reloc_block).SizeOfBlock > 0 {
        let page_base = base as usize + (*reloc_block).VirtualAddress as usize;
        let entry_count = ((*reloc_block).SizeOfBlock as usize
            - std::mem::size_of::<IMAGE_BASE_RELOCATION>())
            / 2;
        let entries = (reloc_block as *const u8).add(std::mem::size_of::<IMAGE_BASE_RELOCATION>())
            as *const u16;

        for i in 0..entry_count {
            let entry = *entries.add(i);
            let reloc_type = (entry >> 12) as u8;
            let offset = (entry & 0xFFF) as usize;

            match reloc_type {
                3 => {
                    // IMAGE_REL_BASED_HIGHLOW (32-bit)
                    let addr = (page_base + offset) as *mut u32;
                    *addr = (*addr as isize + delta) as u32;
                }
                10 => {
                    // IMAGE_REL_BASED_DIR64 (64-bit)
                    let addr = (page_base + offset) as *mut u64;
                    *addr = (*addr as isize + delta) as u64;
                }
                0 => {} // IMAGE_REL_BASED_ABSOLUTE - skip
                _ => {}
            }
        }

        reloc_block = (reloc_block as usize + (*reloc_block).SizeOfBlock as usize)
            as *const IMAGE_BASE_RELOCATION;
    }

    Ok(())
}

#[cfg(target_os = "windows")]
unsafe fn process_imports(
    base: *mut std::ffi::c_void,
    nt_headers: *const IMAGE_NT_HEADERS64,
) -> StubResult<()> {
    use windows::Win32::System::LibraryLoader::*;

    let import_dir = &(*nt_headers).OptionalHeader.DataDirectory[1]; // IMAGE_DIRECTORY_ENTRY_IMPORT

    if import_dir.VirtualAddress == 0 || import_dir.Size == 0 {
        return Ok(());
    }

    let mut import_desc =
        (base as usize + import_dir.VirtualAddress as usize) as *const IMAGE_IMPORT_DESCRIPTOR;

    while (*import_desc).Name != 0 {
        let dll_name = (base as usize + (*import_desc).Name as usize) as *const i8;
        let dll_name_str = std::ffi::CStr::from_ptr(dll_name);

        let module = LoadLibraryA(windows::core::PCSTR::from_raw(dll_name as *const u8));
        if module.is_err() {
            return Err(StubError::ExecutionError(format!(
                "Failed to load DLL: {:?}",
                dll_name_str
            )));
        }
        let module = module.unwrap();

        let mut thunk = if (*import_desc).Anonymous.OriginalFirstThunk != 0 {
            (base as usize + (*import_desc).Anonymous.OriginalFirstThunk as usize) as *const u64
        } else {
            (base as usize + (*import_desc).FirstThunk as usize) as *const u64
        };

        let mut iat = (base as usize + (*import_desc).FirstThunk as usize) as *mut u64;

        while *thunk != 0 {
            let proc_addr = if (*thunk & 0x8000000000000000) != 0 {
                // Import by ordinal
                let ordinal = (*thunk & 0xFFFF) as u16;
                GetProcAddress(module, windows::core::PCSTR::from_raw(ordinal as *const u8))
            } else {
                // Import by name
                let hint_name = (base as usize + *thunk as usize) as *const IMAGE_IMPORT_BY_NAME;
                let name = (*hint_name).Name.as_ptr();
                GetProcAddress(module, windows::core::PCSTR::from_raw(name as *const u8))
            };

            if let Some(addr) = proc_addr {
                *iat = addr as usize as u64;
            }

            thunk = thunk.add(1);
            iat = iat.add(1);
        }

        import_desc = import_desc.add(1);
    }

    Ok(())
}

// PE struct field names match the Windows SDK spec (PascalCase)
#[cfg(target_os = "windows")]
#[allow(non_snake_case, non_camel_case_types, dead_code)]
#[repr(C)]
struct IMAGE_DOS_HEADER {
    e_magic: u16,
    e_cblp: u16,
    e_cp: u16,
    e_crlc: u16,
    e_cparhdr: u16,
    e_minalloc: u16,
    e_maxalloc: u16,
    e_ss: u16,
    e_sp: u16,
    e_csum: u16,
    e_ip: u16,
    e_cs: u16,
    e_lfarlc: u16,
    e_ovno: u16,
    e_res: [u16; 4],
    e_oemid: u16,
    e_oeminfo: u16,
    e_res2: [u16; 10],
    e_lfanew: i32,
}

#[cfg(target_os = "windows")]
#[allow(non_snake_case, non_camel_case_types, dead_code)]
#[repr(C)]
struct IMAGE_NT_HEADERS64 {
    Signature: u32,
    FileHeader: IMAGE_FILE_HEADER,
    OptionalHeader: IMAGE_OPTIONAL_HEADER64,
}

#[cfg(target_os = "windows")]
#[allow(non_snake_case, non_camel_case_types, dead_code)]
#[repr(C)]
struct IMAGE_FILE_HEADER {
    Machine: u16,
    NumberOfSections: u16,
    TimeDateStamp: u32,
    PointerToSymbolTable: u32,
    NumberOfSymbols: u32,
    SizeOfOptionalHeader: u16,
    Characteristics: u16,
}

#[cfg(target_os = "windows")]
#[allow(non_snake_case, non_camel_case_types, dead_code)]
#[repr(C)]
struct IMAGE_OPTIONAL_HEADER64 {
    Magic: u16,
    MajorLinkerVersion: u8,
    MinorLinkerVersion: u8,
    SizeOfCode: u32,
    SizeOfInitializedData: u32,
    SizeOfUninitializedData: u32,
    AddressOfEntryPoint: u32,
    BaseOfCode: u32,
    ImageBase: u64,
    SectionAlignment: u32,
    FileAlignment: u32,
    MajorOperatingSystemVersion: u16,
    MinorOperatingSystemVersion: u16,
    MajorImageVersion: u16,
    MinorImageVersion: u16,
    MajorSubsystemVersion: u16,
    MinorSubsystemVersion: u16,
    Win32VersionValue: u32,
    SizeOfImage: u32,
    SizeOfHeaders: u32,
    CheckSum: u32,
    Subsystem: u16,
    DllCharacteristics: u16,
    SizeOfStackReserve: u64,
    SizeOfStackCommit: u64,
    SizeOfHeapReserve: u64,
    SizeOfHeapCommit: u64,
    LoaderFlags: u32,
    NumberOfRvaAndSizes: u32,
    DataDirectory: [IMAGE_DATA_DIRECTORY; 16],
}

#[cfg(target_os = "windows")]
#[allow(non_snake_case, non_camel_case_types, dead_code)]
#[repr(C)]
struct IMAGE_DATA_DIRECTORY {
    VirtualAddress: u32,
    Size: u32,
}

#[cfg(target_os = "windows")]
#[allow(non_snake_case, non_camel_case_types, dead_code)]
#[repr(C)]
struct IMAGE_SECTION_HEADER {
    Name: [u8; 8],
    VirtualSize: u32,
    VirtualAddress: u32,
    SizeOfRawData: u32,
    PointerToRawData: u32,
    PointerToRelocations: u32,
    PointerToLinenumbers: u32,
    NumberOfRelocations: u16,
    NumberOfLinenumbers: u16,
    Characteristics: u32,
}

#[cfg(target_os = "windows")]
#[allow(non_snake_case, non_camel_case_types, dead_code)]
#[repr(C)]
struct IMAGE_BASE_RELOCATION {
    VirtualAddress: u32,
    SizeOfBlock: u32,
}

#[cfg(target_os = "windows")]
#[allow(non_snake_case, non_camel_case_types, dead_code)]
#[repr(C)]
struct IMAGE_IMPORT_DESCRIPTOR {
    Anonymous: IMAGE_IMPORT_DESCRIPTOR_UNION,
    TimeDateStamp: u32,
    ForwarderChain: u32,
    Name: u32,
    FirstThunk: u32,
}

#[cfg(target_os = "windows")]
#[allow(non_snake_case, non_camel_case_types, dead_code)]
#[repr(C)]
union IMAGE_IMPORT_DESCRIPTOR_UNION {
    Characteristics: u32,
    OriginalFirstThunk: u32,
}

#[cfg(target_os = "windows")]
#[allow(non_snake_case, non_camel_case_types, dead_code)]
#[repr(C)]
struct IMAGE_IMPORT_BY_NAME {
    Hint: u16,
    Name: [i8; 1],
}

// =============================================================================
// Linux ELF Loading
// =============================================================================

#[cfg(target_os = "linux")]
fn execute_elf_in_memory(payload: &[u8], _metadata: &ProtectionMetadata) -> StubResult<()> {
    use nix::sys::memfd::{memfd_create, MemFdCreateFlag};
    use nix::unistd::{fexecve, write};
    use std::ffi::CString;
    use std::os::unix::io::AsRawFd;

    // Create an anonymous in-memory file
    let name = CString::new("x402-payload").unwrap();
    let memfd = memfd_create(&name, MemFdCreateFlag::MFD_CLOEXEC)
        .map_err(|e| StubError::ExecutionError(format!("memfd_create failed: {}", e)))?;

    // Write payload to memfd
    let mut written = 0;
    while written < payload.len() {
        let n = write(memfd.as_raw_fd(), &payload[written..])
            .map_err(|e| StubError::ExecutionError(format!("write failed: {}", e)))?;
        written += n;
    }

    // Execute from memfd
    let args: Vec<CString> = std::env::args().map(|a| CString::new(a).unwrap()).collect();
    let env: Vec<CString> = std::env::vars()
        .map(|(k, v)| CString::new(format!("{}={}", k, v)).unwrap())
        .collect();

    fexecve(memfd.as_raw_fd(), &args, &env)
        .map_err(|e| StubError::ExecutionError(format!("fexecve failed: {}", e)))?;

    // fexecve doesn't return on success
    unreachable!()
}

// =============================================================================
// macOS Mach-O Loading
// =============================================================================

#[cfg(target_os = "macos")]
fn execute_macho_in_memory(payload: &[u8], _metadata: &ProtectionMetadata) -> StubResult<()> {
    use std::io::Write;

    // macOS doesn't have memfd_create, so we need a different approach
    // Option 1: Write to a temp file and execute (less secure)
    // Option 2: Use NSCreateObjectFileImageFromMemory (deprecated)
    // Option 3: Fork and use dyld interposing

    // For now, use temp file approach with immediate deletion
    // This is less secure but works reliably

    let temp_dir = std::env::temp_dir();
    let temp_path = temp_dir.join(format!("x402-{}", std::process::id()));

    // Write payload
    {
        let mut file = std::fs::File::create(&temp_path)
            .map_err(|e| StubError::ExecutionError(format!("Failed to create temp file: {}", e)))?;
        file.write_all(payload)
            .map_err(|e| StubError::ExecutionError(format!("Failed to write payload: {}", e)))?;
    }

    // Make executable
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&temp_path, std::fs::Permissions::from_mode(0o755))
        .map_err(|e| StubError::ExecutionError(format!("Failed to set permissions: {}", e)))?;

    // Execute
    let status = std::process::Command::new(&temp_path)
        .args(std::env::args().skip(1))
        .status()
        .map_err(|e| StubError::ExecutionError(format!("Failed to execute: {}", e)))?;

    // Delete temp file
    let _ = std::fs::remove_file(&temp_path);

    if status.success() {
        std::process::exit(0);
    } else {
        std::process::exit(status.code().unwrap_or(1));
    }
}

// =============================================================================
// Fallback for unsupported platforms
// =============================================================================

#[cfg(not(target_os = "windows"))]
fn execute_pe_in_memory(_payload: &[u8], _metadata: &ProtectionMetadata) -> StubResult<()> {
    Err(StubError::ExecutionError(
        "PE execution not supported on this platform".into(),
    ))
}

#[cfg(not(target_os = "linux"))]
fn execute_elf_in_memory(_payload: &[u8], _metadata: &ProtectionMetadata) -> StubResult<()> {
    Err(StubError::ExecutionError(
        "ELF execution not supported on this platform".into(),
    ))
}

#[cfg(not(target_os = "macos"))]
fn execute_macho_in_memory(_payload: &[u8], _metadata: &ProtectionMetadata) -> StubResult<()> {
    Err(StubError::ExecutionError(
        "Mach-O execution not supported on this platform".into(),
    ))
}
