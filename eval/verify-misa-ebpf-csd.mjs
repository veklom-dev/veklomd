import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { toSentinelAsimProcessEvent } from '../integrations/microsoft/sentinel_asim_exporter.mjs';
import { toMdeThreatIndicator } from '../integrations/microsoft/defender_mde_bridge.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '..');

// 1. Validate Native eBPF for Windows probe for PREVAIL static verifier invariants
const ebpfPath = path.join(root, 'ebpf', 'veklom_lineage_probe.c');
const ebpfSrc = fs.readFileSync(ebpfPath, 'utf8');
assert.ok(ebpfSrc.includes('BPF_MAP_TYPE_RINGBUF'), 'eBPF probe must use BPF_MAP_TYPE_RINGBUF');
assert.ok(ebpfSrc.includes('bpf_ringbuf_output'), 'eBPF probe must emit events via bpf_ringbuf_output');
assert.ok(ebpfSrc.includes('SEC("bind")') && ebpfSrc.includes('SEC("sock_ops")'), 'eBPF probe must declare bind and sock_ops hooks');
assert.ok(!/\bwhile\s*\(|\bfor\s*\(/.test(ebpfSrc), 'eBPF probe must contain zero unbounded loops for PREVAIL pass');

// 2. Validate Microsoft Sentinel ASIM ProcessEvent exporter & Law 25 PII stripping
const sampleSha = 'a95f82315c4ceeb0e437c3022fb5c948e5b12319c65589eb6532f34bb149acef';
const asim = toSentinelAsimProcessEvent({
  sha256: sampleSha,
  processName: 'veklomd.exe',
  pid: 4242,
  parentProcessName: 'Code.exe',
  parentPid: 1100,
  actorSid: 'S-1-5-21-1001',
  receiptId: 'RCPT-MISA-001',
  merkleRoot: 'cf05396b15714d22e6c1f66d04a9b445d8cd6e40200a366cb0a2c256fb0627bb',
  tpmAttested: true,
  motwZoneId: 0,
  rawPromptSecret: 'DO_NOT_EXPORT_TO_SIEM'
});
assert.equal(asim.EventSchema, 'ProcessEvent');
assert.equal(asim.EventSchemaVersion, '0.1.4');
assert.equal(asim.TargetProcessSHA256, sampleSha);
assert.equal(asim.AdditionalFields.sovereignBoundary, 'LAW25_PII_STRIPPED_LOCAL_FIRST');
assert.ok(!JSON.stringify(asim).includes('DO_NOT_EXPORT_TO_SIEM'), 'Sentinel ASIM export must strip raw prompts/PII');

// 3. Validate Microsoft Defender for Endpoint (MDE) Custom Indicator Bridge
const mde = toMdeThreatIndicator({
  sha256: sampleSha,
  motwZoneId: 3,
  contractId: 'PROBOOK-G8-AI-CONTRACT',
  receiptId: 'RCPT-MISA-002'
});
assert.equal(mde.indicatorType, 'FileSha256');
assert.equal(mde.action, 'BlockAndRemediate');
assert.equal(mde.severity, 'High');
assert.equal(mde.generateAlert, true);

// 4. Validate Microsoft Security Copilot Plugin YAML & CSD/MISA package manifest
const copilotYaml = fs.readFileSync(path.join(root, 'integrations', 'microsoft', 'security_copilot_plugin.yaml'), 'utf8');
assert.ok(copilotYaml.includes('Name: VeklomCapabilityOS'), 'Security Copilot plugin descriptor required');
assert.ok(copilotYaml.includes('Type: Bearer'), 'Security Copilot plugin must enforce Bearer auth');

const csdPkg = JSON.parse(fs.readFileSync(path.join(root, 'integrations', 'microsoft', 'csd_misa_package.json'), 'utf8'));
assert.equal(csdPkg.program_alignment.frontier_accelerate_enrolled, true);
assert.equal(csdPkg.program_alignment.settlement_metric, 'Marketplace Billed Sales (MBS)');
assert.ok(csdPkg.misa_integrations.length >= 2, 'MISA requires 2+ native Microsoft Security product integrations');
assert.equal(csdPkg.csd_commercial_thresholds.option_1_mbs_usd, 4000000);
assert.equal(csdPkg.csd_commercial_thresholds.option_2_net_new_customers_over_10k, 12);
assert.equal(csdPkg.csd_commercial_thresholds.option_3_transactions_across_8_customers.transactions, 30);

console.log(JSON.stringify({
  schema: 'veklom.verify_misa_ebpf_csd.v1',
  ebpf_prevail_static_invariants: true,
  sentinel_asim_event_schema: asim.EventSchema,
  law25_pii_stripped: true,
  mde_indicator_action: mde.action,
  security_copilot_plugin_valid: true,
  misa_product_count: csdPkg.misa_integrations.length,
  all_passed: true
}, null, 2));
