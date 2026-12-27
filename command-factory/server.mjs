#!/usr/bin/env node
/**
 * VEKLOM Modular Command Factory — Local COOP/COEP Sovereign Server
 * Bridges the zero-tab spatial UI + SharedArrayBuffer (RCPT-1410) runtime
 * directly to live veklomd.exe hardware telemetry (ZERO mock data).
 */
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const PORT = parseInt(process.env.VEKLOM_FACTORY_PORT || '47900', 10);
const HOST = '127.0.0.1';

function resolveVeklomd() {
  const candidates = [
    path.join(ROOT, 'target', 'release', 'veklomd.exe'),
    path.join(ROOT, 'veklomd.exe'),
    path.join(ROOT, 'target', 'debug', 'veklomd.exe')
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return 'veklomd.exe';
}

const VEKLOMD_BIN = resolveVeklomd();
let eStopActive = false;
let eStopEpoch = 1;
const auditTrail = [];

function recordAudit(action, detail) {
  const entry = {
    seq: auditTrail.length + 1,
    ts: new Date().toISOString(),
    epoch: eStopEpoch,
    action,
    detail
  };
  auditTrail.unshift(entry);
  if (auditTrail.length > 50) auditTrail.pop();
  return entry;
}

function runVeklomd(args, timeoutMs = 15000) {
  return new Promise((resolve) => {
    const t0 = Date.now();
    execFile(VEKLOMD_BIN, args, { windowsHide: true, timeout: timeoutMs, maxBuffer: 4 * 1024 * 1024 }, (err, stdout, stderr) => {
      const elapsed_ms = Date.now() - t0;
      if (err) {
        return resolve({ ok: false, elapsed_ms, error: err.message, stderr: (stderr || '').trim() });
      }
      const raw = (stdout || '').trim();
      try {
        resolve({ ok: true, elapsed_ms, data: JSON.parse(raw) });
      } catch {
        resolve({ ok: true, elapsed_ms, raw });
      }
    });
  });
}

// Cache doctor output briefly (5s) so 1 or 10,000 capsules coalesce onto 1 host probe
let cachedDoctor = { ts: 0, lang: '', payload: null };

async function getDoctor(lang = 'en-CA', deepTpm = false, force = false) {
  const now = Date.now();
  if (!force && !deepTpm && cachedDoctor.payload && cachedDoctor.lang === lang && (now - cachedDoctor.ts) < 5000) {
    return { ...cachedDoctor.payload, cached: true };
  }
  const args = ['doctor', '--lang', lang, '--sign-receipt', '--json'];
  if (deepTpm) args.push('--deep-tpm');
  const res = await runVeklomd(args, deepTpm ? 20000 : 12000);
  const payload = {
    ok: res.ok,
    elapsed_ms: res.elapsed_ms,
    binary: VEKLOMD_BIN,
    e_stop: eStopActive,
    epoch: eStopEpoch,
    doctor: res.data || null,
    error: res.error || null,
    cached: false
  };
  if (res.ok && !deepTpm) {
    cachedDoctor = { ts: now, lang, payload };
  }
  return payload;
}

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Embedder-Policy': 'require-corp',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'Cache-Control': 'no-store'
  });
  res.end(body);
}

function sendFile(res, filePath, contentType) {
  fs.readFile(filePath, (err, data) => {
    if (err) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not Found');
      return;
    }
    res.writeHead(200, {
      'Content-Type': contentType,
      'Cross-Origin-Opener-Policy': 'same-origin',
      'Cross-Origin-Embedder-Policy': 'require-corp',
      'Cross-Origin-Resource-Policy': 'same-origin',
      'Cache-Control': 'no-store'
    });
    res.end(data);
  });
}

function readBody(req) {
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (c) => { data += c; if (data.length > 65536) req.destroy(); });
    req.on('end', () => {
      try { resolve(JSON.parse(data || '{}')); } catch { resolve({}); }
    });
  });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${HOST}:${PORT}`);
  const pathname = url.pathname;

  if (pathname === '/' || pathname === '/index.html') {
    return sendFile(res, path.join(__dirname, 'index.html'), 'text/html; charset=utf-8');
  }
  if (pathname === '/sab-worker.js') {
    return sendFile(res, path.join(__dirname, 'sab-worker.js'), 'application/javascript; charset=utf-8');
  }

  if (pathname === '/api/health') {
    return sendJson(res, 200, {
      ok: true,
      service: 'veklom-command-factory',
      version: '0.1.0',
      binary: VEKLOMD_BIN,
      binary_exists: fs.existsSync(VEKLOMD_BIN),
      e_stop: eStopActive,
      epoch: eStopEpoch,
      coop_coep: true
    });
  }

  if (pathname === '/api/doctor') {
    const lang = url.searchParams.get('lang') === 'fr-CA' ? 'fr-CA' : 'en-CA';
    const deep = url.searchParams.get('deep') === '1';
    const force = url.searchParams.get('force') === '1';
    const out = await getDoctor(lang, deep, force);
    return sendJson(res, out.ok ? 200 : 500, out);
  }

  if (pathname === '/api/query') {
    if (eStopActive) {
      return sendJson(res, 423, { ok: false, error: 'LOCKED_BY_ESTOP', epoch: eStopEpoch });
    }
    const q = (url.searchParams.get('q') || '').trim();
    if (!q) return sendJson(res, 400, { ok: false, error: 'Missing query parameter q' });
    const resCmd = await runVeklomd(['query', q, '--limit', '10', '--json']);
    recordAudit('FTS5_QUERY', `q="${q}" (${resCmd.elapsed_ms} ms)`);
    return sendJson(res, 200, { ok: resCmd.ok, elapsed_ms: resCmd.elapsed_ms, results: resCmd.data || resCmd.raw || [] });
  }

  if (pathname === '/api/estop' && req.method === 'POST') {
    const body = await readBody(req);
    eStopActive = Boolean(body.active);
    eStopEpoch += 1;
    const entry = recordAudit(eStopActive ? 'ESTOP_ENGAGED' : 'ESTOP_CLEARED', `epoch=${eStopEpoch} reason="${body.reason || 'operator'}"`);
    return sendJson(res, 200, { ok: true, e_stop: eStopActive, epoch: eStopEpoch, audit: entry });
  }

  if (pathname === '/api/audit') {
    return sendJson(res, 200, { ok: true, e_stop: eStopActive, epoch: eStopEpoch, entries: auditTrail });
  }

  sendJson(res, 404, { ok: false, error: 'Unknown endpoint' });
});

recordAudit('FACTORY_BOOT', `binary=${path.basename(VEKLOMD_BIN)} coop_coep=enabled`);

server.listen(PORT, HOST, () => {
  console.log(`VEKLOM_COMMAND_FACTORY_READY url=http://${HOST}:${PORT} binary=${VEKLOMD_BIN} coop_coep=true`);
});
