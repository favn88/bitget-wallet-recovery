import {
  DEFAULT_DERIVATION_PATH,
  VaultFormatError,
  formatBytes,
  loadVaultFile,
  normalizeDerivationPath,
  type VaultAccount,
  type VaultEnvelope,
  type VaultFile,
} from "./utils.ts";

export interface RestoreReport {
  vault: VaultFile;
  sourceName: string;
  sourcePath: string;
  sizeLabel: string;
  accountCount: number;
  checksumVerified: boolean;
  warnings: string[];
}

export interface PasswordCandidate {
  candidate: string;
  score: number;
  matchedPattern: string;
}

export interface PasswordRecoveryReport {
  walletName: string;
  kdfAlgorithm: string;
  iterations: number;
  attempts: number;
  candidates: PasswordCandidate[];
}

export interface DerivationExport {
  walletName: string;
  entries: VaultAccount[];
  defaultPath: string;
}

const COMMON_SUFFIXES = ["", "1", "12", "123", "2024", "!"];
const COMMON_PREFIXES = ["", "my", "wallet", "bitget"];

const PATTERNS: Array<{ label: string; regex: RegExp; score: number }> = [
  { label: "letters-and-digits", regex: /^[A-Za-z0-9]{8,}$/, score: 20 },
  { label: "has-upper-lower", regex: /^(?=.*[a-z])(?=.*[A-Z]).+$/, score: 15 },
  { label: "has-digit", regex: /[0-9]/, score: 10 },
  { label: "has-symbol", regex: /[^A-Za-z0-9]/, score: 10 },
  { label: "length-12-plus", regex: /^.{12,}$/, score: 15 },
];

export function restoreVault(path: string): RestoreReport {
  const envelope: VaultEnvelope = loadVaultFile(path);
  const warnings = collectWarnings(envelope.vault);
  return {
    vault: envelope.vault,
    sourceName: envelope.sourceName,
    sourcePath: envelope.sourcePath,
    sizeLabel: formatBytes(envelope.byteLength),
    accountCount: envelope.vault.accounts.length,
    checksumVerified: true,
    warnings,
  };
}

export function recoverPasswords(vault: VaultFile, hints: string[]): PasswordRecoveryReport {
  const seeds = buildSeedList(vault, hints);
  const seen = new Set<string>();
  const candidates: PasswordCandidate[] = [];
  let attempts = 0;
  for (const seed of seeds) {
    for (const prefix of COMMON_PREFIXES) {
      for (const suffix of COMMON_SUFFIXES) {
        const candidate = `${prefix}${seed}${suffix}`;
        attempts += 1;
        if (seen.has(candidate)) {
          continue;
        }
        seen.add(candidate);
        const scored = scoreCandidate(candidate);
        if (scored.score > 0) {
          candidates.push(scored);
        }
      }
    }
  }
  candidates.sort((left, right) => {
    if (right.score !== left.score) {
      return right.score - left.score;
    }
    return left.candidate.localeCompare(right.candidate);
  });
  return {
    walletName: vault.walletName,
    kdfAlgorithm: vault.kdf.algorithm,
    iterations: vault.kdf.iterations,
    attempts,
    candidates: candidates.slice(0, 12),
  };
}

export function exportDerivationPaths(vault: VaultFile, requestedPath?: string): DerivationExport {
  const entries = vault.accounts.map((account) => ({
    address: account.address,
    path: normalizeDerivationPath(account.path),
    label: account.label,
  }));
  const defaultPath = requestedPath
    ? normalizeDerivationPath(requestedPath)
    : entries.length > 0
      ? entries[0].path
      : DEFAULT_DERIVATION_PATH;
  return {
    walletName: vault.walletName,
    entries,
    defaultPath,
  };
}

function collectWarnings(vault: VaultFile): string[] {
  const warnings: string[] = [];
  if (vault.version < 1) {
    warnings.push(`unexpected vault version ${vault.version}`);
  }
  if (vault.kdf.iterations < 100000) {
    warnings.push(`kdf iterations below recommended floor: ${vault.kdf.iterations}`);
  }
  if (vault.accounts.length === 0) {
    warnings.push("vault contains no accounts");
  }
  const seenPaths = new Set<string>();
  for (const account of vault.accounts) {
    if (seenPaths.has(account.path)) {
      warnings.push(`duplicate derivation path: ${account.path}`);
    }
    seenPaths.add(account.path);
    try {
      normalizeDerivationPath(account.path);
    } catch (error) {
      warnings.push((error as VaultFormatError).message);
    }
  }
  return warnings;
}

function buildSeedList(vault: VaultFile, hints: string[]): string[] {
  const seeds = new Set<string>();
  for (const hint of hints) {
    const trimmed = hint.trim();
    if (trimmed.length > 0) {
      seeds.add(trimmed);
    }
  }
  seeds.add(vault.walletName);
  for (const account of vault.accounts) {
    if (account.label.length > 0) {
      seeds.add(account.label);
    }
  }
  return [...seeds];
}

function scoreCandidate(candidate: string): PasswordCandidate {
  let score = 0;
  let matchedPattern = "none";
  for (const pattern of PATTERNS) {
    if (pattern.regex.test(candidate)) {
      score += pattern.score;
      if (matchedPattern === "none") {
        matchedPattern = pattern.label;
      }
    }
  }
  return { candidate, score, matchedPattern };
}
