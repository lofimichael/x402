/**
 * Binary Parsers Index
 *
 * Unified interface for parsing PE, ELF, and Mach-O executables.
 */

import type { ParsedExecutable, Result, ExecutableFormat } from "@x402-sign/core";
import { parsePE, isPE } from "./pe.js";
import { parseELF, isELF } from "./elf.js";
import { parseMachO, isMachO, isFatMachO } from "./macho.js";

// Re-export individual parsers with explicit names to avoid conflicts
export { parsePE, isPE, PE_CONSTANTS, addSection as addPESection, updateEntryPoint as updatePEEntryPoint } from "./pe.js";
export { parseELF, isELF, ELF_CONSTANTS, addSection as addELFSection, updateEntryPoint as updateELFEntryPoint } from "./elf.js";
export { parseMachO, isMachO, isFatMachO, MACHO_CONSTANTS, addSection as addMachOSection, appendData, removeCodeSignature } from "./macho.js";

/**
 * Detect the executable format of a buffer
 */
export function detectFormat(buffer: Uint8Array): ExecutableFormat | null {
  if (isPE(buffer)) {
    return "pe";
  }
  if (isELF(buffer)) {
    return "elf";
  }
  if (isMachO(buffer)) {
    return "macho";
  }
  return null;
}

/**
 * Check if a buffer is a supported executable format
 */
export function isExecutable(buffer: Uint8Array): boolean {
  return detectFormat(buffer) !== null;
}

/**
 * Parse an executable file, automatically detecting the format
 */
export function parseExecutable(buffer: Uint8Array): Result<ParsedExecutable, string> {
  const format = detectFormat(buffer);

  if (!format) {
    // Check if it's a fat binary
    if (isFatMachO(buffer)) {
      return {
        success: false,
        error:
          "Fat/Universal Mach-O binaries are not supported. Please extract a single architecture slice first using 'lipo'.",
      };
    }

    return {
      success: false,
      error:
        "Unsupported executable format. Supported formats: PE (Windows), ELF (Linux/Unix), Mach-O (macOS)",
    };
  }

  switch (format) {
    case "pe":
      return parsePE(buffer);
    case "elf":
      return parseELF(buffer);
    case "macho":
      return parseMachO(buffer);
  }
}

/**
 * Get file extension for an executable format
 */
export function getExtension(format: ExecutableFormat): string {
  switch (format) {
    case "pe":
      return ".exe";
    case "elf":
      return "";
    case "macho":
      return "";
    default:
      throw new Error(`Unknown executable format: ${format satisfies never}`);
  }
}

/**
 * Get platform name for an executable format
 */
export function getPlatform(format: ExecutableFormat): string {
  switch (format) {
    case "pe":
      return "Windows";
    case "elf":
      return "Linux/Unix";
    case "macho":
      return "macOS";
    default:
      throw new Error(`Unknown executable format: ${format satisfies never}`);
  }
}

/**
 * Format file size for display
 */
export function formatFileSize(bytes: number): string {
  const units = ["B", "KB", "MB", "GB"];
  let size = bytes;
  let unitIndex = 0;

  while (size >= 1024 && unitIndex < units.length - 1) {
    size /= 1024;
    unitIndex++;
  }

  return `${size.toFixed(unitIndex > 0 ? 2 : 0)} ${units[unitIndex]}`;
}
