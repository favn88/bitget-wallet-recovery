#!/usr/bin/env node
import { readFileSync } from "node:fs";
import {
  exportDerivationPaths,
  recoverPasswords,
  restoreVault,
} from "./service.ts";
import { VaultFormatError, parseVaultJson } from "./utils.ts";

interface ParsedArgs {
  command: string;
  flags: Map<string, string[]>;
}

const USAGE = [
  "bitget-wallet-recovery <command> --vault <path> [options]",
  "",
  "Commands:",
  "  restore   verify the vault file and print a restore report",
  "  recover   rank candidate passwords from wallet hints",
  "  export    export normalized derivation paths for every account",
  "",
  "Options:",
  "  --vault <path>      path to the exported vault JSON file",
  "  --hint <text>       password hint, repeatable",
  "  --path <path>       derivation path to normalize and report",
  "  --json              emit machine-readable JSON",
].join("\n");

export function parseArgs(argv: string[]): ParsedArgs {
  const flags = new Map<string, string[]>();
  let command = "";
  for (let index = 0; index < argv.length; index += 1) {
    const token = argv[index];
    if (token.startsWith("--")) {
      const key = token.slice(2);
      const next = argv[index + 1];
      if (next === undefined || next.startsWith("--")) {
        flags.set(key, [...(flags.get(key) ?? []), "true"]);
      } else {
        flags.set(key, [...(flags.get(key) ?? []), next]);
        index += 1;
      }
    } else if (command.length === 0) {
      command = token;
    }
  }
  return { command, flags };
}

function flagValue(parsed: ParsedArgs, name: string): string | undefined {
  const values = parsed.flags.get(name);
  return values && values.length > 0 ? values[values.length - 1] : undefined;
}

function flagList(parsed: ParsedArgs, name: string): string[] {
  return parsed.flags.get(name) ?? [];
}

function hasFlag(parsed: ParsedArgs, name: string): boolean {
  return parsed.flags.has(name);
}

function run(argv: string[]): number {
  const parsed = parseArgs(argv);
  if (parsed.command.length === 0 || hasFlag(parsed, "help")) {
    process.stdout.write(`${USAGE}\n`);
    return parsed.command.length === 0 ? 1 : 0;
  }
  const vaultPath = flagValue(parsed, "vault");
  if (vaultPath === undefined) {
    process.stderr.write("error: --vault is required\n");
    return 2;
  }
  const asJson = hasFlag(parsed, "json");
  try {
    if (parsed.command === "restore") {
      const report = restoreVault(vaultPath);
      if (asJson) {
        process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
      } else {
        process.stdout.write(`wallet: ${report.vault.walletName}\n`);
        process.stdout.write(`source: ${report.sourceName} (${report.sizeLabel})\n`);
        process.stdout.write(`accounts: ${report.accountCount}\n`);
        process.stdout.write(`checksum: ${report.checksumVerified ? "verified" : "failed"}\n`);
        for (const warning of report.warnings) {
          process.stdout.write(`warning: ${warning}\n`);
        }
      }
      return 0;
    }
    if (parsed.command === "recover") {
      const vault = parseVaultJson(readFileSync(vaultPath, "utf8"));
      const report = recoverPasswords(vault, flagList(parsed, "hint"));
      if (asJson) {
        process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
      } else {
        process.stdout.write(`wallet: ${report.walletName}\n`);
        process.stdout.write(`kdf: ${report.kdfAlgorithm} (${report.iterations} iterations)\n`);
        process.stdout.write(`attempts: ${report.attempts}\n`);
        for (const candidate of report.candidates) {
          process.stdout.write(`  ${candidate.candidate} score=${candidate.score} pattern=${candidate.matchedPattern}\n`);
        }
      }
      return 0;
    }
    if (parsed.command === "export") {
      const vault = parseVaultJson(readFileSync(vaultPath, "utf8"));
      const report = exportDerivationPaths(vault, flagValue(parsed, "path"));
      if (asJson) {
        process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
      } else {
        process.stdout.write(`wallet: ${report.walletName}\n`);
        process.stdout.write(`default path: ${report.defaultPath}\n`);
        for (const entry of report.entries) {
          process.stdout.write(`  ${entry.path} ${entry.label}\n`);
        }
      }
      return 0;
    }
    process.stderr.write(`error: unknown command ${parsed.command}\n`);
    return 2;
  } catch (error) {
    if (error instanceof VaultFormatError) {
      process.stderr.write(`vault error: ${error.detail}\n`);
      return 3;
    }
    process.stderr.write(`error: ${(error as Error).message}\n`);
    return 1;
  }
}

if (process.argv[1] !== undefined && import.meta.url.endsWith(process.argv[1].replace(/\\/g, "/"))) {
  process.exitCode = run(process.argv.slice(2));
}
