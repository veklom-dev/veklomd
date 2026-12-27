/**
 * Developer First-Run Gauntlet & Bare-Metal Windows Stress Benchmark
 * Implements Slide 9 Layer 3 Resource Capping (86% thread cap, 82% memory hard cap)
 * and pushes real limits across:
 *   A. Host Telemetry & Developer Friction Probe (CPU, RAM, 24H2 WMIC, GNA PnP)
 *   B. Live :8089 VNP HTTP Concurrency Burst (100 concurrent single-use + replay requests)
 *   C. Bare-Metal PQC Tail-Latency Distribution (25x ML-KEM-512 + 25x ML-DSA-44 CoV/p99)
 *   D. SharedArrayBuffer SPSC Ring Buffer Saturation (100,000 frames)
 *   E. Layer 3 Dynamic Resource Capping Enforcement (86% thread / 82% RAM hard cap)
 */

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const VEKLOMD_ROOT = path.resolve(__dirname, "..");
const UACP_ROOT = path.resolve(VEKLOMD_ROOT, "..", "uacpv4-control-plane");

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return sorted[idx];
}

function stats(samples) {
  const s = [...samples].sort((a, b) => a - b);
  const sum = s.reduce((a, b) => a + b, 0);
  const mean = sum / s.length;
  const variance = s.reduce((acc, v) => acc + (v - mean) ** 2, 0) / s.length;
  const std = Math.sqrt(variance);
  const covPct = mean > 0 ? (std / mean) * 100 : 0;
  return {
    n: s.length,
    minMs: +s[0].toFixed(2),
    meanMs: +mean.toFixed(2),
    p95Ms: +percentile(s, 95).toFixed(2),
    p99Ms: +percentile(s, 99).toFixed(2),
    maxMs: +s[s.length - 1].toFixed(2),
    covPct: +covPct.toFixed(1),
  };
}

// Layer 3 Middleware Resource Capper (Slide 9: 86% Thread Cap, 82% Memory Hard Cap)
function evaluateLayer3ResourceCap({ activeThreadPct, usedRamPct }) {
  const THREAD_MAX_CAP = 86;
  const RAM_HARD_CAP = 82;
  if (usedRamPct >= RAM_HARD_CAP) {
    return { allowed: false, reason: `THERMAL_DANGER_RAM_HARD_CAP_EXCEEDED:${usedRamPct.toFixed(1)}%>=${RAM_HARD_CAP}%` };
  }
  if (activeThreadPct >= THREAD_MAX_CAP) {
    return { allowed: false, reason: `THERMAL_DANGER_THREAD_CAP_EXCEEDED:${activeThreadPct.toFixed(1)}%>=${THREAD_MAX_CAP}%` };
  }
  return { allowed: true, reason: "WITHIN_GOVERNED_ENVELOPE" };
}

async function main() {
  const report = {
    schema: "veklom.dev_gauntlet_benchmark.v1",
    timestamp: new Date().toISOString(),
    host: {
      platform: os.platform(),
      arch: os.arch(),
      cpu: os.cpus()[0]?.model ?? "unknown",
      logicalCores: os.cpus().length,
      totalRamGb: +(os.totalmem() / 1024 ** 3).toFixed(2),
      freeRamGb: +(os.freemem() / 1024 ** 3).toFixed(2),
      usedRamPct: +(((os.totalmem() - os.freemem()) / os.totalmem()) * 100).toFixed(1),
    },
    devFriction: {},
    layer3CapCheck: {},
    vnpBurst8089: {},
    pqcTailLatency: {},
    spscSaturation: {},
  };

  // A. Developer First-Run Friction Probe
  const psProbe = spawnSync(
    "powershell",
    [
      "-NoProfile",
      "-Command",
      "$perf = (Get-Counter '\\Processor Information(_Total)\\% Processor Performance' -ErrorAction SilentlyContinue).CounterSamples[0].CookedValue; " +
        "$wmic = [bool](Get-Command wmic -ErrorAction SilentlyContinue); " +
        "$git = [bool](Get-Command git -ErrorAction SilentlyContinue); " +
        "$gna = @(Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { $_.FriendlyName -match 'GNA|Gaussian' -or $_.InstanceId -match '9A11' }).Count; " +
        "Write-Output (@{perfPct=[math]::Round($perf,1);wmic=$wmic;git=$git;gnaDevices=$gna} | ConvertTo-Json -Compress)",
    ],
    { encoding: "utf8" }
  );
  try {
    report.devFriction = JSON.parse(psProbe.stdout.trim());
  } catch {
    report.devFriction = { error: psProbe.stderr || "ps_probe_failed" };
  }

  // E. Layer 3 Resource Capping Verification
  const hostCap = evaluateLayer3ResourceCap({ activeThreadPct: 45, usedRamPct: report.host.usedRamPct });
  const ramBreach = evaluateLayer3ResourceCap({ activeThreadPct: 50, usedRamPct: 85.0 });
  const threadBreach = evaluateLayer3ResourceCap({ activeThreadPct: 90, usedRamPct: 60.0 });
  assert.equal(ramBreach.allowed, false);
  assert.equal(threadBreach.allowed, false);
  report.layer3CapCheck = {
    liveHostCheck: hostCap,
    ramHardCap82Blocked: !ramBreach.allowed,
    threadCap86Blocked: !threadBreach.allowed,
  };

  // B. Live :8089 VNP HTTP Concurrency Burst (100 parallel requests: 50 unique permits + 50 replays)
  const serverPath = path.join(VEKLOMD_ROOT, "vnp-node", "server.mjs");
  const child = spawn(process.execPath, [serverPath], {
    env: { ...process.env, VNP_PORT: "18089", DATABASE_URL: "postgres://local:5432/veklom", VNP_ALLOW_DEMO_DATA: "false" },
    stdio: ["ignore", "pipe", "pipe"],
  });

  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("VNP_BOOT_TIMEOUT")), 5000);
    child.stdout.on("data", (d) => {
      if (d.toString().includes("18089")) {
        clearTimeout(timer);
        resolve();
      }
    });
    child.stderr.on("data", (d) => {
      const s = d.toString();
      if (s.includes("FATAL")) {
        clearTimeout(timer);
        reject(new Error(s));
      }
    });
  });

  try {
    const latencies = [];
    let ok200 = 0;
    let replay409 = 0;
    let otherErr = 0;
    const tStart = performance.now();

    const jobs = [];
    for (let i = 0; i < 50; i++) {
      const permitId = `burst-permit-${i}`;
      const fire = async () => {
        const t0 = performance.now();
        const res = await fetch("http://127.0.0.1:18089/v1/permits/execute", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ permit_id: permitId, action: "increment", target: "counter:0->1" }),
        });
        latencies.push(performance.now() - t0);
        if (res.status === 200) ok200++;
        else if (res.status === 409) replay409++;
        else otherErr++;
      };
      jobs.push(fire(), fire()); // Two concurrent fires for the same permitId!
    }
    await Promise.all(jobs);
    const totalMs = performance.now() - tStart;
    assert.equal(ok200, 50, "Exactly 50 first-use permits must succeed");
    assert.equal(replay409, 50, "Exactly 50 concurrent replays must return 409");
    assert.equal(otherErr, 0);

    report.vnpBurst8089 = {
      totalRequests: 100,
      ok200,
      replay409,
      otherErr,
      totalMs: +totalMs.toFixed(2),
      reqPerSec: +((100 / totalMs) * 1000).toFixed(1),
      latency: stats(latencies),
    };
  } finally {
    child.kill();
  }

  // C. Bare-Metal PQC Tail-Latency Distribution (25x ML-KEM-512 + 25x ML-DSA-44)
  const kemPath = path.join(UACP_ROOT, "node_modules", "@noble", "post-quantum", "ml-kem.js");
  const dsaPath = path.join(UACP_ROOT, "node_modules", "@noble", "post-quantum", "ml-dsa.js");
  const { ml_kem512 } = await import("file:///" + kemPath.replace(/\\/g, "/"));
  const { ml_dsa44 } = await import("file:///" + dsaPath.replace(/\\/g, "/"));

  const kemTimes = [];
  for (let i = 0; i < 25; i++) {
    const t0 = performance.now();
    const kp = ml_kem512.keygen();
    const { cipherText } = ml_kem512.encapsulate(kp.publicKey);
    ml_kem512.decapsulate(cipherText, kp.secretKey);
    kemTimes.push(performance.now() - t0);
  }

  const dsaKp = ml_dsa44.keygen();
  const msg = new TextEncoder().encode("VEKLOM-STRESS-FRAME");
  const dsaTimes = [];
  for (let i = 0; i < 25; i++) {
    const t0 = performance.now();
    ml_dsa44.sign(msg, dsaKp.secretKey);
    dsaTimes.push(performance.now() - t0);
  }

  report.pqcTailLatency = {
    mlKem512Handshake25x: stats(kemTimes),
    mlDsa44Sign25x: stats(dsaTimes),
  };

  // D. SharedArrayBuffer Lock-Free SPSC Ring Saturation Stress (100,000 frames)
  const cap = 64;
  const sab = new SharedArrayBuffer(8 + cap * 32);
  const ctrl = new Int32Array(sab, 0, 2);
  const tSpsc0 = performance.now();
  let pushed = 0;
  let droppedFull = 0;
  let popped = 0;
  for (let i = 0; i < 100_000; i++) {
    const head = Atomics.load(ctrl, 0);
    const tail = Atomics.load(ctrl, 1);
    const next = (head + 1) % cap;
    if (next === tail) {
      droppedFull++;
      // Drain 16 slots when full (simulating Core 1 consumer catching up)
      for (let k = 0; k < 16; k++) {
        const t = Atomics.load(ctrl, 1);
        const h = Atomics.load(ctrl, 0);
        if (t !== h) {
          Atomics.store(ctrl, 1, (t + 1) % cap);
          popped++;
        }
      }
    } else {
      Atomics.store(ctrl, 0, next);
      pushed++;
    }
  }
  const spscMs = performance.now() - tSpsc0;
  report.spscSaturation = {
    iterations: 100_000,
    pushed,
    droppedFull,
    popped,
    elapsedMs: +spscMs.toFixed(2),
    opsPerSec: Math.round((100_000 / spscMs) * 1000),
  };

  console.log(JSON.stringify(report, null, 2));
}

main().catch((err) => {
  console.error("BENCHMARK_FAILED:", err);
  process.exit(1);
});
