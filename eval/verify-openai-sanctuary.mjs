import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const exePath = path.join(rootDir, 'target', 'debug', 'veklomd.exe');
assert.ok(fs.existsSync(exePath), `Missing binary: ${exePath}`);

const port = 47892 + (process.pid % 100);
const baseUrl = `http://127.0.0.1:${port}`;
const tmpMotw = path.join(os.tmpdir(), `veklom_sanctuary_motw_${process.pid}.txt`);
const cleanFile = path.join(rootDir, 'Cargo.toml');

fs.writeFileSync(tmpMotw, 'external payload', 'utf8');
fs.writeFileSync(
  `${tmpMotw}:Zone.Identifier`,
  '[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://untrusted.example/payload.exe\r\n',
  'utf8'
);

const srv = spawn(exePath, ['sanctuary', '--addr', `127.0.0.1:${port}`], {
  cwd: rootDir,
  stdio: ['ignore', 'pipe', 'pipe'],
});

async function waitForHealth() {
  for (let i = 0; i < 30; i++) {
    try {
      const res = await fetch(`${baseUrl}/health`);
      if (res.ok) return await res.json();
    } catch {}
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error('SANCTUARY_BOOT_TIMEOUT');
}

try {
  const health = await waitForHealth();
  assert.equal(health.status, 'ok');
  assert.equal(health.tpm_pcp_ok, true);
  assert.ok(health.wbcl_bytes > 0);

  // 1. OpenAI /v1/models
  const modelsRes = await fetch(`${baseUrl}/v1/models`);
  assert.equal(modelsRes.status, 200);
  const models = await modelsRes.json();
  assert.equal(models.object, 'list');
  assert.ok(models.data.some((m) => m.id === 'veklom-governed'));

  // 2. Clean /v1/chat/completions (explicit healthy admission fixture so contract tests stay deterministic under real host RAM pressure)
  const healthyFixture = {
    total_memory_mb: 16112,
    available_memory_mb: 6144,
    cpu_utilization_pct: 20.0,
    active_inference_workloads: 0,
  };
  const okRes = await fetch(`${baseUrl}/v1/chat/completions`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      model: 'veklom-governed',
      messages: [{ role: 'user', content: 'Verify Visual Studio zero-config sanctuary' }],
      file_path: cleanFile,
      admission_fixture: healthyFixture,
    }),
  });
  assert.equal(okRes.status, 200);
  const okBody = await okRes.json();
  assert.equal(okBody.object, 'chat.completion');
  assert.ok(okBody.id.startsWith('chatcmpl-'));
  assert.ok(okBody.veklom_receipt.receipt_id.startsWith('RCPT-'));
  assert.equal(okBody.veklom_attestation.tpm_verification.pcp_provider_opened, true);
  assert.ok(String(okBody.readiness_state || '').startsWith('VEKLOM Ready'));
  assert.ok(okBody.execution_backend === 'ollama_11434' || okBody.execution_backend === 'software_governance_fallback');

  // 2b. SSE Streaming (/v1/chat/completions with stream=true)
  const sseRes = await fetch(`${baseUrl}/v1/chat/completions`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      model: 'veklom-governed',
      stream: true,
      messages: [{ role: 'user', content: 'Stream check' }],
      file_path: cleanFile,
      admission_fixture: healthyFixture,
    }),
  });
  assert.equal(sseRes.status, 200);
  assert.ok((sseRes.headers.get('content-type') || '').includes('text/event-stream'));
  const sseText = await sseRes.text();
  assert.ok(sseText.includes('chat.completion.chunk'), 'SSE must emit chat.completion.chunk');
  assert.ok(sseText.includes('data: [DONE]'), 'SSE must terminate with data: [DONE]');

  // 3. Adversarial Falsifier: MOTW ZoneId=3 -> 403 PROVENANCE_VIOLATION_MOTW
  const motwRes = await fetch(`${baseUrl}/v1/chat/completions`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      model: 'veklom-governed',
      messages: [{ role: 'user', content: 'Inspect external file' }],
      file_path: tmpMotw,
    }),
  });
  assert.equal(motwRes.status, 403);
  const motwErr = await motwRes.json();
  assert.equal(motwErr.error.code, 'PROVENANCE_VIOLATION_MOTW');

  // 4. Adversarial Falsifier: Memory Cap -> 429 RESOURCE_BUDGET_EXCEEDED
  const memRes = await fetch(`${baseUrl}/v1/chat/completions`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      model: 'veklom-governed',
      messages: [{ role: 'user', content: 'Allocate 10GB' }],
      requested_memory_bytes: 10 * 1024 * 1024 * 1024,
    }),
  });
  assert.equal(memRes.status, 429);
  const memErr = await memRes.json();
  assert.equal(memErr.error.code, 'RESOURCE_BUDGET_EXCEEDED');

  // 5. Adversarial Falsifier: Disallowed API -> 403 CONTRACT_API_VIOLATION
  const apiRes = await fetch(`${baseUrl}/v1/chat/completions`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      model: 'veklom-governed',
      messages: [{ role: 'user', content: 'Load driver' }],
      target_api: 'kernel.driver.load',
    }),
  });
  assert.equal(apiRes.status, 403);
  const apiErr = await apiRes.json();
  assert.equal(apiErr.error.code, 'CONTRACT_API_VIOLATION');

  // 6. Adversarial Falsifier: Temporal SLA -> 403 TEMPORAL_SLA_VIOLATION
  const slaRes = await fetch(`${baseUrl}/v1/chat/completions`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      model: 'veklom-governed',
      messages: [{ role: 'user', content: 'Run 60s task' }],
      estimated_duration_ms: 60000,
    }),
  });
  assert.equal(slaRes.status, 403);
  const slaErr = await slaRes.json();
  assert.equal(slaErr.error.code, 'TEMPORAL_SLA_VIOLATION');

  // 7. Unified `veklomd serve` multiplexer test (Bearer auth 401 -> 200 on the same NDJSON+HTTP port)
  const servePort = 47992 + (process.pid % 100);
  const tmpServeDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veklom_unified_serve_'));
  const serveDb = path.join(tmpServeDir, 'serve.db');
  const serveCbor = path.join(tmpServeDir, 'serve.cborlog');
  const sessionFile = path.join(tmpServeDir, 'veklomd.session.json');
  const unifiedSrv = spawn(
    exePath,
    ['--db', serveDb, '--cborlog', serveCbor, 'serve', '--addr', `127.0.0.1:${servePort}`, '--no-shm'],
    { cwd: rootDir, stdio: ['ignore', 'pipe', 'pipe'] }
  );

  let unifiedVerified = false;
  try {
    let capToken = '';
    for (let i = 0; i < 100; i++) {
      if (fs.existsSync(sessionFile)) {
        const sess = JSON.parse(fs.readFileSync(sessionFile, 'utf8'));
        if (sess.cap_token) {
          capToken = sess.cap_token;
          break;
        }
      }
      await new Promise((r) => setTimeout(r, 150));
    }
    assert.ok(capToken.length > 10, 'Unified serve must emit cap_token in session file');

    // Unauthenticated /v1/models on unified serve MUST fail closed with 401
    const unauthRes = await fetch(`http://127.0.0.1:${servePort}/v1/models`);
    assert.equal(unauthRes.status, 401, 'Unified serve /v1/models without Bearer cap_token must return 401');

    // Authenticated /v1/models on unified serve MUST succeed with 200
    const authRes = await fetch(`http://127.0.0.1:${servePort}/v1/models`, {
      headers: { Authorization: `Bearer ${capToken}` },
    });
    assert.equal(authRes.status, 200, 'Unified serve /v1/models with Bearer cap_token must return 200');
    unifiedVerified = true;
  } finally {
    unifiedSrv.kill();
    await new Promise((r) => setTimeout(r, 250));
    try { fs.rmSync(tmpServeDir, { recursive: true, force: true }); } catch {}
  }

  console.log(
    JSON.stringify(
      {
        schema: 'veklom.openai_sanctuary_falsification.v1',
        endpoint: `${baseUrl}/v1/chat/completions`,
        unified_serve_bearer_401_to_200_verified: unifiedVerified,
        readiness_state: okBody.readiness_state,
        execution_backend: okBody.execution_backend,
        sse_streaming_verified: true,
        health_wbcl_bytes: health.wbcl_bytes,
        receipt_id: okBody.veklom_receipt.receipt_id,
        motw_zone3_blocked_403: true,
        memory_cap_blocked_429: true,
        disallowed_api_blocked_403: true,
        temporal_sla_blocked_403: true,
        all_passed: true,
      },
      null,
      2
    )
  );
} finally {
  srv.kill();
  try {
    fs.unlinkSync(tmpMotw);
  } catch {}
}
