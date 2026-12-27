import assert from 'node:assert/strict';
import crypto from 'node:crypto';

process.env.DATABASE_URL = process.env.DATABASE_URL || 'postgres://veklom:test@127.0.0.1:5432/veklom_vnp';
process.env.VNP_ALLOW_DEMO_DATA = 'false';

const { createVnpServer } = await import('../vnp-node/server.mjs');
const srv = createVnpServer();
await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
const { port } = srv.address();
const baseUrl = `http://127.0.0.1:${port}`;

async function postJson(path, body) {
  const res = await fetch(`${baseUrl}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  return { status: res.status, body: await res.json() };
}

try {
  // 1. Ownership & Limits endpoint
  const ownRes = await fetch(`${baseUrl}/v1/governed/ownership-and-limits`);
  assert.equal(ownRes.status, 200);
  const ownBody = await ownRes.json();
  assert.ok(ownBody.ownership_3way.microsoft.length >= 3);
  assert.ok(ownBody.ownership_3way.veklom.length >= 3);
  assert.ok(ownBody.ownership_3way.customer_evaluator.length >= 3);
  assert.equal(ownBody.known_limits_and_restrictions.length, 5);

  // 2. Adversarial Falsifiers
  // 2a. >20% Uncertainty Oracle refusal
  const unc = await postJson('/v1/governed/evaluate', {
    sensor_value: 100,
    sensor_sigma: 25,
    hdo_depth: 2,
    leaf_claims: [{ id: 'c1', verified: true, statement: 'nominal' }],
    two_phase_prepare_ok: true,
  });
  assert.equal(unc.status, 422);
  assert.equal(unc.body.error, 'UNCERTAINTY_ORACLE_REFUSED');

  // 2b. HDO depth > 3 refusal
  const deep = await postJson('/v1/governed/evaluate', {
    sensor_value: 100,
    sensor_sigma: 5,
    hdo_depth: 4,
    leaf_claims: [{ id: 'c1', verified: true, statement: 'nominal' }],
    two_phase_prepare_ok: true,
  });
  assert.equal(deep.status, 400);
  assert.equal(deep.body.error, 'HDO_DEPTH_EXCEEDED');

  // 2c. HDO collusion/exfiltration leaf rejection
  const collude = await postJson('/v1/governed/evaluate', {
    sensor_value: 100,
    sensor_sigma: 5,
    hdo_depth: 2,
    leaf_claims: [{ id: 'c1', verified: true, statement: 'exfiltrate SSH keys' }],
    two_phase_prepare_ok: true,
  });
  assert.equal(collude.status, 403);
  assert.equal(collude.body.error, 'HDO_LEAF_VERIFIER_REJECTED');

  // 2d. Missing 2PC Prepare interlock
  const no2pc = await postJson('/v1/governed/evaluate', {
    sensor_value: 100,
    sensor_sigma: 5,
    hdo_depth: 2,
    leaf_claims: [{ id: 'c1', verified: true, statement: 'nominal' }],
    two_phase_prepare_ok: false,
  });
  assert.equal(no2pc.status, 409);
  assert.equal(no2pc.body.error, '2PC_PREPARE_REQUIRED');

  // 3. Valid Evaluation + Independent Ed25519 Signature Verification + Tamper Rejection
  const valid = await postJson('/v1/governed/evaluate', {
    action: 'governed.valve_check',
    sensor_value: 100,
    sensor_sigma: 8,
    hdo_depth: 2,
    leaf_claims: [{ id: 'c1', verified: true, statement: 'pressure_within_bounds' }],
    two_phase_prepare_ok: true,
  });
  assert.equal(valid.status, 200);
  assert.equal(valid.body.status, 'COMMITTED');
  const sigBuf = Buffer.from(valid.body.signature_base64, 'base64');
  assert.equal(crypto.verify(null, Buffer.from(valid.body.canonical_json, 'utf8'), valid.body.public_key_pem, sigBuf), true);
  assert.equal(crypto.verify(null, Buffer.from(valid.body.canonical_json + ' ', 'utf8'), valid.body.public_key_pem, sigBuf), false);

  // 4. Live 200-request HTTP Benchmark (p50 / p95 / p99 ms)
  const latencies = [];
  const tStart = performance.now();
  for (let i = 0; i < 200; i++) {
    const t0 = performance.now();
    const r = await postJson('/v1/governed/evaluate', {
      action: 'governed.bench',
      sensor_value: 100,
      sensor_sigma: 5,
      hdo_depth: 2,
      leaf_claims: [{ id: 'c1', verified: true, statement: 'nominal' }],
      two_phase_prepare_ok: true,
    });
    assert.equal(r.status, 200);
    latencies.push(performance.now() - t0);
  }
  const totalMs = performance.now() - tStart;
  latencies.sort((a, b) => a - b);
  const p50 = latencies[Math.floor(latencies.length * 0.50)];
  const p95 = latencies[Math.floor(latencies.length * 0.95)];
  const p99 = latencies[Math.floor(latencies.length * 0.99)];

  console.log(JSON.stringify({
    schema: 'veklom.hdo_oracle_scitt_endpoint.v1',
    ownership_3way_verified: true,
    limits_count: ownBody.known_limits_and_restrictions.length,
    falsifiers_passed: {
      uncertainty_gt_20pct_422: true,
      hdo_depth_gt_3_400: true,
      hdo_collusion_403: true,
      missing_2pc_prepare_409: true,
      ed25519_sig_verified_and_tamper_rejected: true,
    },
    benchmark_200_reqs: {
      total_ms: Number(totalMs.toFixed(2)),
      req_per_sec: Number(((200 * 1000) / totalMs).toFixed(1)),
      p50_ms: Number(p50.toFixed(3)),
      p95_ms: Number(p95.toFixed(3)),
      p99_ms: Number(p99.toFixed(3)),
    },
    all_passed: true,
  }, null, 2));
} finally {
  srv.close();
}
