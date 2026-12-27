import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const exePath = path.join(rootDir, 'target', 'debug', 'veklomd.exe');

assert.ok(fs.existsSync(exePath), `Missing binary: ${exePath}`);

const tmpBase = path.join(os.tmpdir(), `veklom_eval_motw_${process.pid}.txt`);
const tmpAds = `${tmpBase}:Zone.Identifier`;
const cleanFile = path.join(rootDir, 'Cargo.toml');

try {
  // 1. Write real NTFS Alternate Data Stream (:Zone.Identifier ZoneId=3)
  fs.writeFileSync(tmpBase, 'untrusted external download sample', 'utf8');
  fs.writeFileSync(
    tmpAds,
    '[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://external.example/\r\nHostUrl=https://cdn.example/sample.exe\r\n',
    'utf8'
  );

  const untrustedRaw = execFileSync(exePath, ['--json', 'latent-apis', '--path', tmpBase], {
    cwd: rootDir,
    encoding: 'utf8',
    timeout: 15000,
  });
  const untrusted = JSON.parse(untrustedRaw.trim());

  assert.equal(untrusted.schema, 'veklom.latent_windows_apis.v1');
  assert.ok(untrusted.asset_intelligence.logical_processors >= 1);
  assert.ok(untrusted.asset_intelligence.total_phys_gb > 0);
  assert.ok(untrusted.operational_truth.qpc_frequency_hz > 0);
  assert.ok(typeof untrusted.operational_truth.tcp_ipv4_entries === 'number' && untrusted.operational_truth.tcp_ipv4_entries >= 0);
  assert.equal(untrusted.provenance.etw_advapi32_symbols_ok, true);
  assert.equal(untrusted.provenance.motw?.ads_present, true);
  assert.equal(untrusted.provenance.motw?.zone_id, 3);
  assert.equal(untrusted.provenance.motw?.untrusted_external, true);
  assert.equal(untrusted.tpm_verification.tbs_submit_command_ok, true);
  assert.equal(untrusted.tpm_verification.wbcl_tcg_log_ok, true);
  assert.ok(untrusted.tpm_verification.wbcl_bytes > 0);
  assert.equal(untrusted.tpm_verification.ncrypt_create_claim_export, true);
  assert.equal(untrusted.tpm_verification.ncrypt_verify_claim_export, true);
  assert.equal(untrusted.tpm_verification.pcp_provider_opened, true);

  // 2. Falsify with clean local file (must report ads_present=false, untrusted_external=false)
  const cleanRaw = execFileSync(exePath, ['--json', 'latent-apis', '--path', cleanFile], {
    cwd: rootDir,
    encoding: 'utf8',
    timeout: 15000,
  });
  const clean = JSON.parse(cleanRaw.trim());
  assert.equal(clean.provenance.motw?.ads_present, false);
  assert.equal(clean.provenance.motw?.untrusted_external, false);

  console.log(
    JSON.stringify(
      {
        schema: 'veklom.verify_latent_windows_apis.v1',
        logical_processors: untrusted.asset_intelligence.logical_processors,
        tcp_ipv4_entries: untrusted.operational_truth.tcp_ipv4_entries,
        motw_zone3_detected: untrusted.provenance.motw.untrusted_external,
        motw_clean_file_rejected_false_positive: !clean.provenance.motw.untrusted_external,
        tbs_submit_command_ok: untrusted.tpm_verification.tbs_submit_command_ok,
        wbcl_bytes: untrusted.tpm_verification.wbcl_bytes,
        wbcl_sha256: untrusted.tpm_verification.wbcl_sha256,
        ncrypt_claim_exports:
          untrusted.tpm_verification.ncrypt_create_claim_export &&
          untrusted.tpm_verification.ncrypt_verify_claim_export,
        ai_governance: untrusted.ai_governance,
        all_passed: true,
      },
      null,
      2
    )
  );
} finally {
  try {
    fs.unlinkSync(tmpBase);
  } catch {}
}
