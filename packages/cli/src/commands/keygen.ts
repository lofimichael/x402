/**
 * Keygen Command
 *
 * Generates an Ed25519 keypair for developer signing.
 */

import * as fs from "fs/promises";
import * as path from "path";
import { generateKeypair } from "@x402-sign/core";

// =============================================================================
// CLI Interface
// =============================================================================

export interface KeygenOptions {
  output?: string;
  json?: boolean;
}

/**
 * Execute keygen command from CLI options
 */
export async function executeKeygen(options: KeygenOptions): Promise<void> {
  const keypair = generateKeypair();

  if (options.json) {
    console.log(JSON.stringify(keypair, null, 2));
    return;
  }

  if (options.output) {
    const keyDir = path.dirname(options.output);
    await fs.mkdir(keyDir, { recursive: true });

    // Write private key file
    const privateKeyPath = options.output;
    await fs.writeFile(privateKeyPath, keypair.privateKey + "\n", { mode: 0o600 });

    // Write public key file alongside
    const publicKeyPath = privateKeyPath + ".pub";
    await fs.writeFile(publicKeyPath, keypair.publicKey + "\n", { mode: 0o644 });

    console.log("\n🔑 Ed25519 Keypair Generated\n");
    console.log(`  Private key:  ${privateKeyPath}`);
    console.log(`  Public key:   ${publicKeyPath}`);
    console.log(`\n  Public key:   ${keypair.publicKey}`);
    console.log("\n  ⚠️  Keep your private key secret! Never commit it to git.\n");
  } else {
    // Print to stdout
    console.log("\n🔑 Ed25519 Keypair Generated\n");
    console.log(`  Private key:  ${keypair.privateKey}`);
    console.log(`  Public key:   ${keypair.publicKey}`);
    console.log("\n  ⚠️  Save your private key securely. It cannot be recovered.\n");
  }
}
