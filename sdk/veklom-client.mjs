// VEKLOM Sovereign Daemon SDK (Zero-Dependency Node.js / TypeScript ESM Client)
// Auto-discovers `veklomd.session.json` (per-instance 256-bit capability token + loopback address)
// and communicates over a persistent TCP keep-alive NDJSON channel (<3.3 ms p50).
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';

export function discoverSession(dbOrSessionPath) {
  const p = dbOrSessionPath.endsWith('.json')
    ? dbOrSessionPath
    : path.join(path.dirname(dbOrSessionPath), 'veklomd.session.json');
  if (!fs.existsSync(p)) {
    throw new Error(`veklomd session file not found at ${p}. Start daemon with: veklomd serve`);
  }
  return JSON.parse(fs.readFileSync(p, 'utf8'));
}

export class VeklomClient {
  constructor({ host = '127.0.0.1', port = 47891, capToken }) {
    if (!capToken) throw new Error('capToken is required (ambient localhost access is denied by veklomd ISO-02).');
    this.host = host;
    this.port = port;
    this.capToken = capToken;
    this.socket = null;
    this.buffer = '';
    this.queue = [];
  }

  static fromSessionFile(dbOrSessionPath) {
    const s = discoverSession(dbOrSessionPath);
    const [host, portStr] = String(s.addr || '127.0.0.1:47891').split(':');
    return new VeklomClient({ host, port: Number(portStr), capToken: s.cap_token });
  }

  connect() {
    if (this.socket && !this.socket.destroyed) return Promise.resolve();
    return new Promise((resolve, reject) => {
      const sock = net.createConnection({ host: this.host, port: this.port }, () => {
        sock.setNoDelay(true);
        this.socket = sock;
        resolve();
      });
      sock.on('data', (chunk) => {
        this.buffer += chunk.toString('utf8');
        let nl;
        while ((nl = this.buffer.indexOf('\n')) !== -1) {
          const line = this.buffer.slice(0, nl).trim();
          this.buffer = this.buffer.slice(nl + 1);
          if (!line) continue;
          const next = this.queue.shift();
          if (next) {
            try {
              next.resolve(JSON.parse(line));
            } catch (e) {
              next.reject(e);
            }
          }
        }
      });
      sock.on('error', (err) => {
        while (this.queue.length) this.queue.shift().reject(err);
        reject(err);
      });
      sock.on('close', () => {
        this.socket = null;
        while (this.queue.length) this.queue.shift().reject(new Error('veklomd connection closed'));
      });
    });
  }

  async send(op, params = {}) {
    await this.connect();
    const payload = JSON.stringify({ op, cap_token: this.capToken, ...params }) + '\n';
    return new Promise((resolve, reject) => {
      this.queue.push({ resolve, reject });
      this.socket.write(payload, 'utf8');
    });
  }

  status() {
    return this.send('status');
  }

  query(q, { assetType = null, limit = 10, dedupe = true } = {}) {
    const params = { q, limit, dedupe };
    if (assetType) params.asset_type = assetType;
    return this.send('query', params);
  }

  signEpochAsync() {
    return this.send('tpm_sign_async');
  }

  shutdown() {
    return this.send('shutdown');
  }

  close() {
    if (this.socket && !this.socket.destroyed) this.socket.end();
    this.socket = null;
  }
}
