//! Hardware fingerprinting for license binding
//!
//! Generates a unique identifier for the machine to bind licenses
//! and prevent copying to other machines.

use crate::{crypto::sha256, StubResult};
use sysinfo::System;

/// Generate a hardware fingerprint for the current machine
///
/// The fingerprint combines multiple hardware identifiers:
/// - CPU model and core count
/// - Total system memory
/// - MAC addresses of network interfaces
/// - Hostname
/// - OS information
///
/// This makes it difficult to spoof without significant effort.
pub fn generate_fingerprint() -> StubResult<String> {
    let mut components = Vec::new();

    // System information
    let mut sys = System::new_all();
    sys.refresh_all();

    // CPU information
    if let Some(cpu) = sys.cpus().first() {
        components.push(format!("cpu:{}", cpu.brand()));
    }
    components.push(format!("cores:{}", sys.cpus().len()));

    // Memory (rounded to nearest GB for stability)
    let total_mem_gb = sys.total_memory() / (1024 * 1024 * 1024);
    components.push(format!("mem:{}gb", total_mem_gb));

    // Hostname
    if let Some(hostname) = System::host_name() {
        components.push(format!("host:{}", hostname));
    }

    // OS
    if let Some(os_name) = System::name() {
        components.push(format!("os:{}", os_name));
    }
    if let Some(os_version) = System::os_version() {
        components.push(format!("osver:{}", os_version));
    }

    // MAC addresses
    match get_mac_addresses() {
        Ok(macs) => {
            for mac in macs {
                components.push(format!("mac:{}", mac));
            }
        }
        Err(_) => {
            // MAC address not available - use fallback
            components.push("mac:unavailable".to_string());
        }
    }

    // Platform-specific identifiers
    #[cfg(target_os = "windows")]
    {
        if let Ok(id) = get_windows_machine_guid() {
            components.push(format!("wmguid:{}", id));
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(id) = get_linux_machine_id() {
            components.push(format!("lmid:{}", id));
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(id) = get_macos_hardware_uuid() {
            components.push(format!("hwuuid:{}", id));
        }
    }

    // Sort for consistency
    components.sort();

    // Join and hash
    let combined = components.join("|");
    let hash = sha256(combined.as_bytes());

    Ok(hex::encode(hash))
}

/// Get MAC addresses of network interfaces
fn get_mac_addresses() -> StubResult<Vec<String>> {
    let mut macs = Vec::new();

    if let Ok(mac) = mac_address::get_mac_address() {
        if let Some(addr) = mac {
            macs.push(addr.to_string());
        }
    }

    // Try to get all MAC addresses
    if let Ok(all_macs) = mac_address::mac_address_by_name("eth0") {
        if let Some(addr) = all_macs {
            if !macs.contains(&addr.to_string()) {
                macs.push(addr.to_string());
            }
        }
    }

    if let Ok(all_macs) = mac_address::mac_address_by_name("en0") {
        if let Some(addr) = all_macs {
            if !macs.contains(&addr.to_string()) {
                macs.push(addr.to_string());
            }
        }
    }

    Ok(macs)
}

/// Get Windows Machine GUID from registry
#[cfg(target_os = "windows")]
fn get_windows_machine_guid() -> StubResult<String> {
    use std::process::Command;

    // Use reg query to get MachineGuid
    let output = Command::new("reg")
        .args([
            "query",
            "HKLM\\SOFTWARE\\Microsoft\\Cryptography",
            "/v",
            "MachineGuid",
        ])
        .output()
        .map_err(|e| crate::StubError::Io(e.to_string()))?;

    let stdout = String::from_utf8_lossy(&output.stdout);

    // Parse the output to extract the GUID
    for line in stdout.lines() {
        if line.contains("MachineGuid") {
            if let Some(guid) = line.split_whitespace().last() {
                return Ok(guid.to_string());
            }
        }
    }

    Err(crate::StubError::Io("MachineGuid not found".into()))
}

/// Get Linux machine ID from /etc/machine-id
#[cfg(target_os = "linux")]
fn get_linux_machine_id() -> StubResult<String> {
    std::fs::read_to_string("/etc/machine-id")
        .or_else(|_| std::fs::read_to_string("/var/lib/dbus/machine-id"))
        .map(|s| s.trim().to_string())
        .map_err(|e| crate::StubError::Io(e.to_string()))
}

/// Get macOS hardware UUID
#[cfg(target_os = "macos")]
fn get_macos_hardware_uuid() -> StubResult<String> {
    use std::process::Command;

    let output = Command::new("ioreg")
        .args(["-rd1", "-c", "IOPlatformExpertDevice"])
        .output()
        .map_err(|e| crate::StubError::Io(e.to_string()))?;

    let stdout = String::from_utf8_lossy(&output.stdout);

    // Parse output to find IOPlatformUUID
    for line in stdout.lines() {
        if line.contains("IOPlatformUUID") {
            // Extract UUID from line like: "IOPlatformUUID" = "XXXXXXXX-XXXX-..."
            if let Some(start) = line.find('"') {
                let rest = &line[start + 1..];
                if let Some(end) = rest.rfind('"') {
                    let inner = &rest[..end];
                    if let Some(eq_pos) = inner.find("\" = \"") {
                        return Ok(inner[eq_pos + 5..].to_string());
                    }
                }
            }
        }
    }

    Err(crate::StubError::Io("Hardware UUID not found".into()))
}

/// Verify that current fingerprint matches expected
pub fn verify_fingerprint(expected: &str) -> StubResult<bool> {
    let current = generate_fingerprint()?;
    Ok(current == expected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_fingerprint() {
        let fp = generate_fingerprint().unwrap();
        assert_eq!(fp.len(), 64); // SHA-256 = 32 bytes = 64 hex chars

        // Should be deterministic
        let fp2 = generate_fingerprint().unwrap();
        assert_eq!(fp, fp2);
    }
}
