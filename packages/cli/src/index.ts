#!/usr/bin/env node
/**
 * x402-protect CLI
 *
 * Transform executables into x402 payment-protected binaries.
 *
 * Usage:
 *   x402-protect protect --input app.exe --pay-to 0x... --price 9.99 --network base
 *   x402-protect inspect app-protected.exe
 *   x402-protect verify app-protected.exe
 */

import { Command } from "commander";
import { executeProtect, type ProtectOptions } from "./commands/protect.js";
import { executeInspect, type InspectOptions } from "./commands/inspect.js";
import { executeVerify, type VerifyOptions } from "./commands/verify.js";

// =============================================================================
// CLI Setup
// =============================================================================

const program = new Command();

program
  .name("x402-protect")
  .description("Transform executables into x402 payment-protected binaries")
  .version("0.1.0");

// =============================================================================
// Protect Command
// =============================================================================

program
  .command("protect")
  .description("Protect an executable with x402 payment verification")
  .requiredOption("-i, --input <file>", "Input executable file")
  .option("-o, --output <file>", "Output protected file (default: input-protected.ext)")
  .requiredOption("-p, --pay-to <address>", "Wallet address to receive payments (0x...)")
  .requiredOption("--price <amount>", "Price in USDC (e.g., 9.99)")
  .option("-n, --network <network>", "Blockchain network", "base")
  .option("--facilitator <url>", "Custom facilitator URL")
  .option("-d, --description <text>", "Description for the payment")
  .option("--no-hardware-bind", "Disable hardware binding (not recommended)")
  .action(async (options) => {
    try {
      const protectOptions: ProtectOptions = {
        input: options.input,
        output: options.output,
        payTo: options.payTo,
        price: options.price,
        network: options.network,
        facilitator: options.facilitator,
        description: options.description,
        hardwareBind: options.hardwareBind,
      };

      await executeProtect(protectOptions);
    } catch (error) {
      console.error(`\n❌ Error: ${error instanceof Error ? error.message : error}\n`);
      process.exit(1);
    }
  });

// =============================================================================
// Inspect Command
// =============================================================================

program
  .command("inspect")
  .description("Inspect an executable to view protection metadata")
  .argument("<file>", "File to inspect")
  .option("--json", "Output as JSON")
  .action(async (file, options) => {
    try {
      const inspectOptions: InspectOptions = {
        file,
        json: options.json,
      };

      await executeInspect(inspectOptions);
    } catch (error) {
      console.error(`\n❌ Error: ${error instanceof Error ? error.message : error}\n`);
      process.exit(1);
    }
  });

// =============================================================================
// Verify Command
// =============================================================================

program
  .command("verify")
  .description("Verify license status for a protected file")
  .argument("<file>", "Protected file to verify")
  .option("--json", "Output as JSON")
  .action(async (file, options) => {
    try {
      const verifyOptions: VerifyOptions = {
        file,
        json: options.json,
      };

      await executeVerify(verifyOptions);
    } catch (error) {
      console.error(`\n❌ Error: ${error instanceof Error ? error.message : error}\n`);
      process.exit(1);
    }
  });

// =============================================================================
// Info Command
// =============================================================================

program
  .command("info")
  .description("Display information about x402-protect")
  .action(() => {
    console.log(`
╔═══════════════════════════════════════════════════════════════════╗
║                         x402-protect                               ║
║                                                                    ║
║   Transform any executable into a payment-protected binary.       ║
║   Uses HTTP 402 + blockchain for instant, trustless licensing.    ║
╚═══════════════════════════════════════════════════════════════════╝

📋 How It Works:

  1. PROTECT: Encrypt your executable with x402-protect
  2. DISTRIBUTE: Share via any channel (even torrents!)
  3. PAYMENT: Users pay via blockchain to unlock
  4. EXECUTE: App runs after payment verification

🔐 Security Features:

  • AES-256-GCM payload encryption
  • Hardware-bound licenses (copy protection)
  • Blockchain-verified payments (no central server)
  • Memory-only decryption (no temp files)

💰 Supported Networks:

  • Base (mainnet) - Low fees, fast settlement
  • Base Sepolia (testnet) - For development
  • Ethereum - Higher fees, maximum decentralization
  • More coming soon...

📚 Resources:

  • x402 Protocol: https://x402.org
  • Documentation: https://github.com/coinbase/x402
  • Facilitator API: https://docs.cdp.coinbase.com/x402

🚀 Quick Start:

  # Protect an executable
  x402-protect protect \\
    --input myapp.exe \\
    --pay-to 0x1234567890abcdef1234567890abcdef12345678 \\
    --price 9.99 \\
    --network base

  # Inspect a protected file
  x402-protect inspect myapp-protected.exe

  # Check license status
  x402-protect verify myapp-protected.exe
`);
  });

// =============================================================================
// Parse and Execute
// =============================================================================

program.parse();
