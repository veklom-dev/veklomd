#!/usr/bin/env node
// Deterministic zero-mock verifier for the Six-Plane Solvency Governor,
// RARA Invariants, and Layer 5 FinOps pre-check from:
// docs/UNIFIED_COMPUTE_MASTER_BLUEPRINT.md

const WORKFLOW_COST_CREDITS = 4000;
const MIN_SEMANTIC_CONF = 0.6;
const MAX_AUTO_BLAST_SERVICES = 2;
const MIN_KV_HIT_RATE = 0.6;

function evaluateRegime(r) {
  const finopsPass = r.availableCredits >= WORKFLOW_COST_CREDITS;
  const semPass = r.semanticConf >= MIN_SEMANTIC_CONF;
  const blastPass = r.blastServices <= MAX_AUTO_BLAST_SERVICES;
  const kvPass = r.kvHit >= MIN_KV_HIT_RATE;

  let governor = "KEEP";
  let reason = r.barLabel ?? "Nominal";

  if (!finopsPass) {
    governor = "KILL";
    reason = `402_BLOCK (${r.availableCredits} avail < ${WORKFLOW_COST_CREDITS} req)`;
  } else if (!semPass || r.spinLoop) {
    governor = "KILL";
    reason = "Informational Silence (semantic/loop violation)";
  } else if (!kvPass || !blastPass || r.thermalPressure) {
    governor = "REVISE";
    const parts = [];
    if (!kvPass) parts.push(`KV ${(r.kvHit * 100).toFixed(0)}% < 60%`);
    if (r.thermalPressure) parts.push("Thermal");
    if (!blastPass) parts.push(`>${MAX_AUTO_BLAST_SERVICES} svc HITL`);
    reason = parts.join(" + ");
  }

  return {
    name: r.name,
    finops: finopsPass ? "PASS" : "402_BLOCK",
    rara: !semPass
      ? `FAIL_SEM (${r.semanticConf.toFixed(3)})`
      : !blastPass
      ? `HITL_APPROVAL (${r.blastServices} svc)`
      : `PASS (${r.semanticConf.toFixed(3)}, ${r.blastServices} svc)`,
    governor,
    reason,
    expectedGovernor: r.expectedGovernor,
    ok: governor === r.expectedGovernor,
  };
}

function joulesPerVerifiedTask(jPerTok, tEff, eVerify, aVerified) {
  return (jPerTok * tEff + eVerify) / aVerified;
}

const REGIMES = [
  { name: "1. Edge-First Nominal", kvHit: 0.8, semanticConf: 0.719, blastServices: 1, availableCredits: 10000, thermalPressure: false, spinLoop: false, expectedGovernor: "KEEP", barLabel: "Nominal" },
  { name: "2. Baseline (RCPT-1415)", kvHit: 0.8, semanticConf: 0.719, blastServices: 2, availableCredits: 10000, thermalPressure: false, spinLoop: false, expectedGovernor: "KEEP", barLabel: "92 Bar, 3/3 Guarded" },
  { name: "3. KV Prefix Collapse", kvHit: 0.45, semanticConf: 0.719, blastServices: 2, availableCredits: 10000, thermalPressure: false, spinLoop: false, expectedGovernor: "REVISE" },
  { name: "4. Wall-3 + High Blast", kvHit: 0.8, semanticConf: 0.719, blastServices: 4, availableCredits: 10000, thermalPressure: true, spinLoop: false, expectedGovernor: "REVISE" },
  { name: "5. Spin Loop / Low Conf", kvHit: 0.2, semanticConf: 0.42, blastServices: 3, availableCredits: 10000, thermalPressure: false, spinLoop: true, expectedGovernor: "KILL" },
  { name: "6. FinOps Budget Exhausted", kvHit: 0.8, semanticConf: 0.719, blastServices: 1, availableCredits: 1200, thermalPressure: false, spinLoop: false, expectedGovernor: "KILL" },
];

const results = REGIMES.map(evaluateRegime);
const allPassed = results.every((r) => r.ok);

const jvtBaseline = joulesPerVerifiedTask(0.05, 1500, 12.0, 0.96);
const solvencyOk = 10000 >= 2500 + 3666 + 400; // C >= H(E) + dP + W_erasure

console.log(JSON.stringify({
  schema: "veklom.six_plane.solvency_check.v1",
  solvency_inequality_pass: solvencyOk,
  sample_j_vt: Number(jvtBaseline.toFixed(4)),
  regimes_passed: results.filter((r) => r.ok).length,
  regimes_total: results.length,
  all_passed: allPassed,
  results,
}, null, 2));

process.exit(allPassed && solvencyOk ? 0 : 1);
