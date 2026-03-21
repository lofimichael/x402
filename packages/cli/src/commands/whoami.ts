/**
 * Whoami Command
 *
 * Displays the signing identity derived from a key file.
 */

import * as fs from "fs/promises";
import { getPublicKey } from "@x402-sign/core";

// =============================================================================
// CLI Interface
// =============================================================================

export interface WhoamiOptions {
  keyFile: string;
}

/**
 * Execute whoami command from CLI options
 */
export async function executeWhoami(options: WhoamiOptions): Promise<void> {
  try {
    const keyContent = await fs.readFile(options.keyFile, "utf-8");
    const privateKeyHex = keyContent.trim();

    const publicKey = getPublicKey(privateKeyHex);

    console.log("\n🔑 Signing Identity\n");
    console.log(`  Key File:     ${options.keyFile}`);
    console.log(`  Public Key:   ${publicKey}`);
    console.log("");
  } catch (error) {
    if (error instanceof Error && "code" in error && (error as NodeJS.ErrnoException).code === "ENOENT") {
      console.log(`\nNo signing identity found. Run \`x402-sign keygen -o ${options.keyFile}\` to create one.\n`);
    } else {
      throw error;
    }
  }
}
