import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { basename } from "node:path";

export interface VaultKdf {
  algorithm: string;
  iterations: number;
  salt: string;
  digest: string;
}

export interface VaultAccount {
  address: string;
  path: string;
  label: string;
}

export interface VaultFile {
  version: number;
  walletName: string;
  kdf: VaultKdf;
  ciphertext: string;
  accounts: VaultAccount[];
  checksum: string;
}

export interface VaultEnvelope {
  vault: VaultFile;
  sourcePath: string;
  sourceName: string;
  byteLength: number;
}

export class VaultFormatError extends Error {
  readonly detail: string;

  constructor(detail: string) {
    super(detail);
    this.name = "VaultFormatError";
    this.detail = detail;
  }
}

export const DEFAULT_DERIVATION_PATH = "m/44'/60'/0'/0/0";

export function checksumOf(payload: string): string {
  return createHash("sha256").update(payload, "utf8").digest("hex");
}

export function canonicalPayload(vault: Omit<VaultFile, "checksum">): string {
  const accounts = vault.accounts
    .map((account) => `${account.path}|${account.address}|${account.label}`)
    .join(";");
  return [
    `version=${vault.version}`,
    `wallet=${vault.walletName}`,
    `kdf=${vault.kdf.algorithm}:${vault.kdf.iterations}:${vault.kdf.salt}:${vault.kdf.digest}`,
    `ciphertext=${vault.ciphertext}`,
    `accounts=${accounts}`,
  ].join("\n");
}

export function verifyChecksum(vault: VaultFile): boolean {
  const { checksum, ...rest } = vault;
  return checksumOf(canonicalPayload(rest)) === checksum;
}

export function parseVaultJson(text: string): VaultFile {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch (error) {
    throw new VaultFormatError(`vault file is not valid JSON: ${(error as Error).message}`);
  }
  if (typeof raw !== "object" || raw === null) {
    throw new VaultFormatError("vault file must contain a JSON object");
  }
  const record = raw as Record<string, unknown>;
  const kdfRaw = record.kdf;
  if (typeof kdfRaw !== "object" || kdfRaw === null) {
    throw new VaultFormatError("vault file is missing the kdf section");
  }
  const kdfRecord = kdfRaw as Record<string, unknown>;
  const kdf: VaultKdf = {
    algorithm: requireString(kdfRecord.algorithm, "kdf.algorithm"),
    iterations: requireNumber(kdfRecord.iterations, "kdf.iterations"),
    salt: requireString(kdfRecord.salt, "kdf.salt"),
    digest: requireString(kdfRecord.digest, "kdf.digest"),
  };
  const accountsRaw = record.accounts;
  if (!Array.isArray(accountsRaw)) {
    throw new VaultFormatError("vault file is missing the accounts list");
  }
  const accounts: VaultAccount[] = accountsRaw.map((entry, index) => {
    if (typeof entry !== "object" || entry === null) {
      throw new VaultFormatError(`accounts[${index}] must be an object`);
    }
    const account = entry as Record<string, unknown>;
    return {
      address: requireString(account.address, `accounts[${index}].address`),
      path: requireString(account.path, `accounts[${index}].path`),
      label: typeof account.label === "string" ? account.label : "",
    };
  });
  const vault: VaultFile = {
    version: requireNumber(record.version, "version"),
    walletName: requireString(record.walletName, "walletName"),
    kdf,
    ciphertext: requireString(record.ciphertext, "ciphertext"),
    accounts,
    checksum: requireString(record.checksum, "checksum"),
  };
  if (!verifyChecksum(vault)) {
    throw new VaultFormatError("vault checksum does not match its contents");
  }
  return vault;
}

export function loadVaultFile(path: string): VaultEnvelope {
  const text = readFileSync(path, "utf8");
  const vault = parseVaultJson(text);
  return {
    vault,
    sourcePath: path,
    sourceName: basename(path),
    byteLength: Buffer.byteLength(text, "utf8"),
  };
}

export function normalizeDerivationPath(path: string): string {
  const trimmed = path.trim();
  if (trimmed.length === 0) {
    throw new VaultFormatError("derivation path must not be empty");
  }
  const segments = trimmed.split("/");
  if (segments[0] !== "m") {
    throw new VaultFormatError(`derivation path must start with m: ${path}`);
  }
  const normalized: string[] = ["m"];
  for (const segment of segments.slice(1)) {
    if (segment.length === 0) {
      throw new VaultFormatError(`derivation path contains an empty segment: ${path}`);
    }
    const hardened = segment.endsWith("'");
    const digits = hardened ? segment.slice(0, -1) : segment;
    if (!/^[0-9]+$/.test(digits)) {
      throw new VaultFormatError(`derivation path segment is not numeric: ${segment}`);
    }
    normalized.push(`${Number.parseInt(digits, 10)}${hardened ? "'" : ""}`);
  }
  return normalized.join("/");
}

export function formatBytes(count: number): string {
  if (count < 1024) {
    return `${count} B`;
  }
  const units = ["KiB", "MiB", "GiB"];
  let value = count / 1024;
  let unitIndex = 0;
  while (value >= 1024 && unitIndex < units.length - 1) {
    value /= 1024;
    unitIndex += 1;
  }
  return `${value.toFixed(1)} ${units[unitIndex]}`;
}

function requireString(value: unknown, field: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new VaultFormatError(`${field} must be a non-empty string`);
  }
  return value;
}

function requireNumber(value: unknown, field: string): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    throw new VaultFormatError(`${field} must be a non-negative number`);
  }
  return value;
}
