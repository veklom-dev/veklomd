// Deterministic verification test for sdk/veklom-client.mjs
// Spins up a real local loopback NDJSON server matching src/daemon.rs's exact wire schema
// (ISO-02 cap_token 401 enforcement, session discovery, status, query, tpm_sign_async, shutdown).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { discoverSession, VeklomClient } from './veklom-client.mjs';

function startProtocolServer(expectedToken) {
  return new Promise((resolve) => {
    const server = net.createServer((socket) => {
      let buf = '';
      socket.on('data', (chunk) => {
        buf += chunk.toString('utf8');
        let nl;
        while ((nl = buf.indexOf('\n')) !== -1) {
          const raw = buf.slice(0, nl).trim();
          buf = buf.slice(nl + 1);
          if (!raw) continue;
          const req = JSON.parse(raw);
          if (req.cap_token !== expectedToken) {
            socket.write(JSON.stringify({ status: 401, error: 'R-ISO02-AMBIENT-DENIED: invalid cap_token' }) + '\n');
            continue;
          }
          if (req.op === 'status') {
            socket.write(JSON.stringify({
              status: 200,
              rss_mb: 11.2,
              wal_read_pool_size: 4,
              sqlite_handle_age_s: 0.42,
              sqlite_rotations: 0,
              usn_enabled: true,
              watch_root: 'C:\\eval',
              usn_cycles: 3,
              usn_assets_ingested: 1,
              shm_section: 'Local\\VeklomShmRing_test',
              shm_events_processed: 0,
              tpm_busy: false,
              tpm_events_submitted: 0,
              tpm_events_sealed: 0,
              tpm_strikes: 0,
              tpm_rejected_ram_503: 0,
              tpm_last_sign_ms: 0,
              ram_gate_tier: 'Slm3bAllowed',
              avail_phys_gb: 6.4,
            }) + '\n');
          } else if (req.op === 'query') {
            socket.write(JSON.stringify({
              status: 200,
              server_us: 412,
              raw_count: 1,
              count: 1,
              duplicates_collapsed: 0,
              hits: [{ canonical: { name: 'SKILL.md', blake3_hash: 'b3:deadbeef', asset_type: req.asset_type || 'skill' }, copy_count: 1, duplicate_paths: [] }],
            }) + '\n');
          } else if (req.op === 'tpm_sign_async') {
            socket.write(JSON.stringify({ status: 202, detail: 'queued', events_submitted: 1, events_sealed: 0, tpm_strikes: 0 }) + '\n');
          } else if (req.op === 'shutdown') {
            socket.write(JSON.stringify({ status: 200, detail: 'shutting_down' }) + '\n');
          } else {
            socket.write(JSON.stringify({ status: 400, error: `Unknown op: ${req.op}` }) + '\n');
          }
        }
      });
    });
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({ server, port });
    });
  });
}

test('VeklomClient enforces capToken, discovers session file, and matches src/daemon.rs wire schema', async () => {
  const token = 'a'.repeat(64);
  const { server, port } = await startProtocolServer(token);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veklom-sdk-test-'));
  const sessionPath = path.join(tmpDir, 'veklomd.session.json');
  const dbPath = path.join(tmpDir, 'veklom.db');

  try {
    // 1. Fail-closed constructor guard
    assert.throws(() => new VeklomClient({ host: '127.0.0.1', port }), /capToken is required/);

    // 2. Session discovery from sibling DB path
    fs.writeFileSync(sessionPath, JSON.stringify({
      pid: process.pid,
      addr: `127.0.0.1:${port}`,
      cap_token: token,
      shm_section: 'Local\\VeklomShmRing_test',
      watch_root: 'C:\\eval',
      db_path: dbPath,
    }));
    const session = discoverSession(dbPath);
    assert.equal(session.addr, `127.0.0.1:${port}`);
    assert.equal(session.cap_token, token);

    // 3. Invalid token gets fail-closed 401
    const badClient = new VeklomClient({ host: '127.0.0.1', port, capToken: 'wrong-token' });
    const denied = await badClient.status();
    assert.equal(denied.status, 401);
    badClient.close();

    // 4. Valid client from session file runs status -> query -> signEpochAsync -> shutdown
    const client = VeklomClient.fromSessionFile(dbPath);
    const st = await client.status();
    assert.equal(st.status, 200);
    assert.equal(st.wal_read_pool_size, 4);
    assert.equal(st.usn_enabled, true);

    const qr = await client.query('SKILL.md', { assetType: 'skill', limit: 5, dedupe: true });
    assert.equal(qr.status, 200);
    assert.equal(qr.count, 1);
    assert.equal(qr.hits[0].canonical.name, 'SKILL.md');

    const sig = await client.signEpochAsync();
    assert.equal(sig.status, 202);
    assert.equal(sig.events_submitted, 1);

    const sd = await client.shutdown();
    assert.equal(sd.status, 200);
    assert.equal(sd.detail, 'shutting_down');
    client.close();
  } finally {
    server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
