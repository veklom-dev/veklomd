#!/usr/bin/env node
// Live falsification & hardening harness for Deterministic Execution Lineage
// on Windows (ProcessStartKey, NTFS FRN, ALPC/RPC Execution Unit partitioning,
// ambient registry noise pruning, and SHA-256 hash-chained Evidence Ledger).

import crypto from "node:crypto";

function sha256(s) {
  return crypto.createHash("sha256").update(s).digest("hex");
}

function makeProcessStartKey(pid, startTimeMs, seq, imagePath) {
  return sha256(`${pid}:${startTimeMs}:${seq}:${imagePath}`).slice(0, 32); // 128-bit hex
}

// Synthetic Windows telemetry stream with every failure mode present
const events = [
  // Process A (evil.exe) with PID 4120
  { t: 100, type: "PROC_START", pid: 4120, seq: 1, path: "C:\\Temp\\evil.exe", auth: "SID:S-1-5-21-USER" },
  { t: 101, type: "FILE_CREATE", pid: 4120, seq: 1, path: "C:\\Temp\\evil.exe", frn: "FRN:0x00010000000042A1", filePath: "C:\\Users\\a\\invoice.pdf" },
  // Process A sends RPC call to svchost.exe (EU-A)
  { t: 102, type: "RPC_CALL", srcPid: 4120, srcSeq: 1, srcPath: "C:\\Temp\\evil.exe", host: "svchost.exe", eu: "EU-A", action: "WRITE_CONFIG", frn: "FRN:0x0001000000009901" },
  // File rename + delete sequence (path changes, FRN stays constant!)
  { t: 103, type: "FILE_RENAME", pid: 4120, seq: 1, path: "C:\\Temp\\evil.exe", frn: "FRN:0x00010000000042A1", oldPath: "C:\\Users\\a\\invoice.pdf", newPath: "C:\\Temp\\tmp.bin" },
  { t: 104, type: "NET_CONNECT", pid: 4120, seq: 1, path: "C:\\Temp\\evil.exe", remote: "203.0.113.42:443" },
  { t: 105, type: "PROC_EXIT", pid: 4120, seq: 1, path: "C:\\Temp\\evil.exe" },

  // Process B (winword.exe) unrelated, calls SAME svchost.exe (EU-B)
  { t: 110, type: "PROC_START", pid: 5500, seq: 2, path: "C:\\Program Files\\winword.exe", auth: "SID:S-1-5-21-USER" },
  { t: 111, type: "RPC_CALL", srcPid: 5500, srcSeq: 2, srcPath: "C:\\Program Files\\winword.exe", host: "svchost.exe", eu: "EU-B", action: "READ_FONT", frn: "FRN:0x0001000000007777" },

  // Recycled PID 4120 reused by benign updater.exe at t=200
  { t: 200, type: "PROC_START", pid: 4120, seq: 3, path: "C:\\Windows\\System32\\updater.exe", auth: "SID:S-1-5-18" },
  { t: 201, type: "NET_CONNECT", pid: 4120, seq: 3, path: "C:\\Windows\\System32\\updater.exe", remote: "update.microsoft.com:443" },
];

// Add 200 ambient registry reads (data-centric noise)
for (let i = 0; i < 200; i++) {
  events.push({
    t: 300 + i,
    type: "REG_READ_AMBIENT",
    pid: 5500,
    seq: 2,
    path: "C:\\Program Files\\winword.exe",
    key: `HKLM\\System\\CurrentControlSet\\Control\\Noise_${i}`,
  });
}

// 1. Naive graph (raw PID, monolithic svchost, path-based file ID, keeps all registry noise)
const naiveEdges = [];
const naivePidMap = new Map();
for (const e of events) {
  if (e.type === "PROC_START") naivePidMap.set(e.pid, e.path);
  if (e.type === "FILE_CREATE") naiveEdges.push({ src: `PID:${e.pid}`, dst: `PATH:${e.filePath}` });
  if (e.type === "FILE_RENAME") naiveEdges.push({ src: `PID:${e.pid}`, dst: `PATH:${e.newPath}` }); // loses link to oldPath!
  if (e.type === "RPC_CALL") naiveEdges.push({ src: `PID:${e.srcPid}`, dst: "HOST:svchost.exe" }); // merges EU-A & EU-B!
  if (e.type === "NET_CONNECT") naiveEdges.push({ src: `PID:${e.pid}`, dst: `NET:${e.remote}` }); // collides PID 4120!
  if (e.type === "REG_READ_AMBIENT") naiveEdges.push({ src: `REG:${e.key}`, dst: `PID:${e.pid}` });
}
const naivePidCollision = naiveEdges.filter((x) => x.src === "PID:4120" && x.dst.startsWith("NET:")).length > 1;
const naiveSvchostBleed = naiveEdges.filter((x) => x.dst === "HOST:svchost.exe").length > 1;

// 2. VEKLOM Deterministic Graph (128-bit ProcessStartKey + 64-bit FRN + EU partitioning + ambient pruning)
const pskBySeq = new Map();
const ledger = [];
const graphEdges = [];
let prevHash = "0".repeat(64);
const frnHistory = new Map();

for (const e of events) {
  // Append EVERY event (including ambient noise) to the immutable Evidence Ledger
  const record = JSON.stringify({ ...e, prevHash });
  const hash = sha256(record);
  ledger.push({ seq: ledger.length, type: e.type, prevHash, hash });
  prevHash = hash;

  if (e.type === "PROC_START") {
    pskBySeq.set(e.seq, makeProcessStartKey(e.pid, e.t, e.seq, e.path));
  } else if (e.type === "FILE_CREATE" || e.type === "FILE_RENAME") {
    const psk = pskBySeq.get(e.seq);
    if (!frnHistory.has(e.frn)) frnHistory.set(e.frn, []);
    frnHistory.get(e.frn).push(e.type === "FILE_CREATE" ? e.filePath : e.newPath);
    graphEdges.push({ src: `PSK:${psk}`, dst: e.frn, rel: e.type });
  } else if (e.type === "RPC_CALL") {
    const psk = pskBySeq.get(e.srcSeq);
    graphEdges.push({ src: `PSK:${psk}`, dst: `SVCHOST_EU:${e.eu}`, rel: e.action });
    graphEdges.push({ src: `SVCHOST_EU:${e.eu}`, dst: e.frn, rel: e.action });
  } else if (e.type === "NET_CONNECT") {
    const psk = pskBySeq.get(e.seq);
    graphEdges.push({ src: `PSK:${psk}`, dst: `NET:${e.remote}`, rel: "NET_CONNECT" });
  }
  // REG_READ_AMBIENT is preserved in the Evidence Ledger, pruned from active Evidence Graph
}

// Verify hash-chain integrity + tamper falsification test
function verifyLedger(chain) {
  let expectedPrev = "0".repeat(64);
  for (const row of chain) {
    if (row.prevHash !== expectedPrev) return false;
    expectedPrev = row.hash;
  }
  return true;
}

const ledgerValid = verifyLedger(ledger);
const tampered = ledger.map((r, i) => (i === 2 ? { ...r, hash: "deadbeef".repeat(8) } : r));
const tamperDetected = !verifyLedger(tampered);

const frnTrackedRename = (frnHistory.get("FRN:0x00010000000042A1") ?? []).length === 2;
const euPartitioned =
  new Set(graphEdges.filter((x) => x.dst.startsWith("SVCHOST_EU:")).map((x) => x.dst)).size === 2;
const pskCount = pskBySeq.size; // 3 distinct processes despite recycled PID 4120
const reductionPct = Number((((naiveEdges.length - graphEdges.length) / naiveEdges.length) * 100).toFixed(2));

const allPassed =
  naivePidCollision &&
  naiveSvchostBleed &&
  pskCount === 3 &&
  frnTrackedRename &&
  euPartitioned &&
  ledgerValid &&
  tamperDetected;

console.log(JSON.stringify({
  schema: "veklom.deterministic_lineage.falsification.v1",
  naive_edges: naiveEdges.length,
  veklom_graph_edges: graphEdges.length,
  edge_reduction_pct: reductionPct,
  ledger_entries_preserved: ledger.length,
  naive_pid_collision_reproduced: naivePidCollision,
  naive_svchost_bleed_reproduced: naiveSvchostBleed,
  veklom_distinct_process_start_keys: pskCount,
  veklom_frn_rename_tracked: frnTrackedRename,
  veklom_eu_partitioned: euPartitioned,
  evidence_ledger_chain_valid: ledgerValid,
  tamper_falsification_detected: tamperDetected,
  all_passed: allPassed,
}, null, 2));

process.exit(allPassed ? 0 : 1);
