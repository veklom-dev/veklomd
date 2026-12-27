import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const exePath = path.join(rootDir, 'target', 'debug', 'veklomd.exe');
assert.ok(fs.existsSync(exePath), `Missing binary: ${exePath}`);

const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veklom_e2e_chain_'));
const dbPath = path.join(workDir, 'e2e.db');
const cborPath = path.join(workDir, 'e2e.cborlog');
const assetDir = path.join(workDir, 'assets');
fs.mkdirSync(assetDir, { recursive: true });

const cleanAsset = path.join(assetDir, 'SKILL.md');
const motwAsset = path.join(assetDir, 'claude_desktop_config.json');

function runJson(args, expectZero = true) {
  const res = spawnSync(exePath, ['--db', dbPath, '--cborlog', cborPath, '--json', ...args], {
    cwd: rootDir,
    encoding: 'utf8',
    timeout: 30000,
  });
  if (expectZero && res.status !== 0) {
    throw new Error(`veklomd ${args.join(' ')} failed (${res.status}): ${res.stderr || res.stdout}`);
  }
  return { status: res.status, data: JSON.parse(String(res.stdout || '').trim()) };
}

try {
  // 1. Create real Windows NTFS assets (including real :Zone.Identifier MOTW ADS)
  fs.writeFileSync(cleanAsset, '# Clean Local Skill\nVEKLOM_E2E_PROOF=1\n', 'utf8');
  fs.writeFileSync(motwAsset, '{"mcpServers":{"test":{"command":"node"}}}\n', 'utf8');
  fs.writeFileSync(`${motwAsset}:Zone.Identifier`, '[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://untrusted.example/mcp.json\r\n', 'utf8');

  // 2. Scan & associate assets in SQLite WAL + .cborlog + Invariant 5
  const scanArr = runJson(['scan', '--root', assetDir]).data;
  const scanRes = Array.isArray(scanArr) ? scanArr[0] : scanArr;
  assert.ok(scanRes.assets_discovered >= 2, `Expected >=2 discovered assets, got ${scanRes.assets_discovered}`);

  const queryRes = runJson(['query', 'SKILL', '--limit', '5']).data;
  const hit = Array.isArray(queryRes) ? queryRes[0] : (queryRes.results?.[0] ?? queryRes.items?.[0]);
  assert.ok(hit && hit.path.toLowerCase().includes('skill.md'), 'Query must locate SKILL.md');

  // Verify MOTW provenance on mcp_config.json
  const motwProbe = runJson(['latent-apis', '--path', motwAsset]).data;
  assert.equal(motwProbe.provenance.motw.ads_present, true);
  assert.equal(motwProbe.provenance.motw.untrusted_external, true);

  // 3. RFC 6962 Merkle Inclusion Proof
  const merkleRes = runJson(['merkle-proof']).data;
  assert.equal(merkleRes.inclusion_verified, true, 'Merkle inclusion proof must verify');

  // 4. Bind Invariant 5 State Root to Hardware TPM 2.0 (MS_PLATFORM_CRYPTO_PROVIDER)
  const tpmRes = runJson(['tpm-checkpoint']).data;
  assert.equal(tpmRes.tpm_signature?.signed, true, 'TPM checkpoint must sign state root');

  // 5. Independent Verification (verify --check-disk)
  const verifyOk = runJson(['verify', '--check-disk']).data;
  assert.equal(verifyOk.lineage_valid, true);
  assert.equal(verifyOk.cborlog.valid, true);
  assert.equal(verifyOk.integrity_failures.length, 0);
  assert.ok(verifyOk.verified_unchanged >= 2);

  // 6a. Deliberate Asset Tamper (1-byte mutation preserving mtime -> MUST trigger INTEGRITY_FAILURE)
  const origStat = fs.statSync(cleanAsset);
  const origBuf = fs.readFileSync(cleanAsset);
  const tamperedBuf = Buffer.from(origBuf);
  tamperedBuf[0] = tamperedBuf[0] ^ 0x01;
  fs.writeFileSync(cleanAsset, tamperedBuf);
  fs.utimesSync(cleanAsset, origStat.atime, origStat.mtime);

  const verifyTamperedAsset = runJson(['verify', '--check-disk'], false).data;
  assert.ok(
    verifyTamperedAsset.integrity_failures.some((p) => p.toLowerCase().includes('skill.md')),
    '1-byte asset mutation with preserved mtime MUST be classified as integrity_failure'
  );

  // Restore clean asset, then 6b. Deliberate .cborlog Frame Tamper (1-byte mutation -> CRC-32C failure)
  fs.writeFileSync(cleanAsset, origBuf);
  fs.utimesSync(cleanAsset, origStat.atime, origStat.mtime);

  const cborBytes = fs.readFileSync(cborPath);
  assert.ok(cborBytes.length > 10);
  cborBytes[cborBytes.length - 3] ^= 0xff;
  fs.writeFileSync(cborPath, cborBytes);

  const verifyTamperedCbor = runJson(['verify'], false).data;
  assert.equal(verifyTamperedCbor.cborlog.valid, false, '1-byte .cborlog corruption MUST fail CRC-32C');

  console.log(
    JSON.stringify(
      {
        schema: 'veklom.e2e_telemetry_crypto_chain.v1',
        indexed_assets: scanRes.assets_discovered,
        motw_zone3_detected: true,
        merkle_root: merkleRes.inclusion_proof.root_hash,
        merkle_inclusion_verified: merkleRes.inclusion_verified,
        tpm_signed: tpmRes.tpm_signature.signed,
        clean_verified_unchanged: verifyOk.verified_unchanged,
        tampered_asset_caught_as_integrity_failure: true,
        tampered_cborlog_caught_by_crc32c: true,
        all_passed: true,
      },
      null,
      2
    )
  );
} finally {
  fs.rmSync(workDir, { recursive: true, force: true });
}
