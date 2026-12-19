import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  exportDerivationPaths,
  recoverPasswords,
  restoreVault,
} from "./service.ts";
import {
  canonicalPayload,
  checksumOf,
  parseVaultJson,
  type VaultFile,
} from "./utils.ts";

function buildVault(): VaultFile {
  const base: Omit<VaultFile, "checksum"> = {
    version: 2,
    walletName: "sample-vault",
    kdf: {
      algorithm: "scrypt",
      iterations: 262144,
      salt: "sample-salt-value",
      digest: "sha256",
    },
    ciphertext: "base64-encoded-cipher-blob",
    accounts: [
      {
        address: "sample-address-primary",
        path: "m/44'/60'/0'/0/0",
        label: "primary",
      },
      {
        address: "sample-address-secondary",
        path: "m/44'/60'/0'/0/1",
        label: "savings",
      },
    ],
  };
  return { ...base, checksum: checksumOf(canonicalPayload(base)) };
}

test("restoreVault verifies checksum and reports account summary", () => {
  const directory = mkdtempSync(join(tmpdir(), "bitget-vault-"));
  try {
    const vaultPath = join(directory, "vault.json");
    writeFileSync(vaultPath, JSON.stringify(buildVault()), "utf8");
    const report = restoreVault(vaultPath);
    assert.equal(report.checksumVerified, true);
    assert.equal(report.accountCount, 2);
    assert.equal(report.vault.walletName, "sample-vault");
    assert.deepEqual(report.warnings, []);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("recoverPasswords ranks hints and exportDerivationPaths normalizes paths", () => {
  const vault = buildVault();
  const recovery = recoverPasswords(vault, ["sample-vault", "primary"]);
  assert.ok(recovery.attempts > 0);
  assert.ok(recovery.candidates.length > 0);
  assert.equal(recovery.candidates[0].score >= recovery.candidates[recovery.candidates.length - 1].score, true);
  const exported = exportDerivationPaths(vault, "m/44'/60'/0'/0/2");
  assert.equal(exported.defaultPath, "m/44'/60'/0'/0/2");
  assert.equal(exported.entries.length, 2);
  assert.equal(exported.entries[1].path, "m/44'/60'/0'/0/1");
});

test("parseVaultJson rejects a tampered checksum", () => {
  const vault = buildVault();
  const tampered = { ...vault, ciphertext: "altered-cipher-blob" };
  assert.throws(() => parseVaultJson(JSON.stringify(tampered)), /checksum/);
});
