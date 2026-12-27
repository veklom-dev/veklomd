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

const port = 47910 + (process.pid % 50);
const baseUrl = `http://127.0.0.1:${port}`;
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veklom_live_e2e_'));
const dbPath = path.join(tmpDir, 'veklom.db');
const cborPath = path.join(tmpDir, 'veklom.cborlog');
const sessionFile = path.join(tmpDir, 'veklomd.session.json');

const srv = spawn(exePath, ['--db', dbPath, '--cborlog', cborPath, 'serve', '--addr', `127.0.0.1:${port}`, '--no-shm'], {
  cwd: rootDir,
  stdio: ['ignore', 'pipe', 'pipe'],
});

async function waitForSessionAndHealth() {
  for (let i = 0; i < 40; i++) {
    try {
      if (fs.existsSync(sessionFile)) {
        const sess = JSON.parse(fs.readFileSync(sessionFile, 'utf8'));
        const res = await fetch(`${baseUrl}/health`, {
          headers: { Authorization: `Bearer ${sess.cap_token}` },
        });
        if (res.ok) return { sess, health: await res.json() };
      }
    } catch {}
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error('LIVE_E2E_BOOT_TIMEOUT');
}

try {
  const { sess, health } = await waitForSessionAndHealth();
  assert.equal(health.status, 'ok');
  assert.equal(health.tpm_pcp_ok, true);

  // Send a real AI request routed through veklomd governance -> live Ollama 127.0.0.1:11434
  const res = await fetch(`${baseUrl}/v1/chat/completions`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${sess.cap_token}`,
    },
    body: JSON.stringify({
      model: 'llama3.2:latest',
      messages: [{ role: 'user', content: 'Reply with exactly the single word: VEKLOM_VERIFIED' }],
      file_path: path.join(rootDir, 'Cargo.toml'),
    }),
  });
  assert.equal(res.status, 200, `Expected 200, got ${res.status}`);
  const body = await res.json();

  assert.equal(body.execution_backend, 'ollama_11434', `Expected real ollama_11434 execution, got ${body.execution_backend}`);
  assert.equal(body.assurance_levels.platform_verified, true);
  assert.equal(body.assurance_levels.runtime_provider_verified, true);
  assert.equal(body.assurance_levels.workload_execution_verified, true);
  assert.ok(body.veklom_receipt.receipt_id.startsWith('RCPT-'));
  const reply = body.choices?.[0]?.message?.content || '';
  assert.ok(reply.length > 0 && !reply.includes('Software Fallback'), 'Must return live Ollama inference output');

  console.log(JSON.stringify({
    schema: 'veklom.live_e2e_ollama_workload.v1',
    execution_backend: body.execution_backend,
    readiness_state: body.readiness_state,
    platform_verified: body.assurance_levels.platform_verified,
    runtime_provider_verified: body.assurance_levels.runtime_provider_verified,
    workload_execution_verified: body.assurance_levels.workload_execution_verified,
    receipt_id: body.veklom_receipt.receipt_id,
    model_reply_preview: reply.slice(0, 80),
    all_passed: true,
  }, null, 2));
} finally {
  try { srv.kill(); } catch {}
  try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
}
