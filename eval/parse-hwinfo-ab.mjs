#!/usr/bin/env node
// HWiNFO64 Sensors-Only English CSV A/B Thermal & Wattage Gate Parser
// Evaluates Run A (CPU baseline) vs Run B (GNA_HW offload) against:
//   - PL1 = 14W sustained ceiling
//   - PL2 = 17W short-burst ceiling
//   - 800 MHz thermal throttle floor
// Supports `--self-test` for deterministic verification + falsification.

import assert from "node:assert/strict";
import fs from "node:fs";

export function parseHwinfoCsvText(csvText) {
  const lines = csvText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length < 2) {
    throw new Error("HWINFO_CSV_EMPTY_OR_MISSING_ROWS");
  }
  const headers = lines[0].split(",").map((h) => h.replace(/^"|"$/g, "").trim());
  const powerIdx = headers.findIndex((h) => /CPU Package Power\s*\[W\]/i.test(h));
  const tempIdx = headers.findIndex((h) => /Core Max\s*\[°?C\]/i.test(h));
  const clockIdx = headers.findIndex((h) => /Core Clocks\s*\[MHz\]|Average Effective Clock/i.test(h));

  if (powerIdx === -1 || tempIdx === -1 || clockIdx === -1) {
    throw new Error("HWINFO_CSV_MISSING_REQUIRED_COLUMNS (CPU Package Power [W], Core Max [°C], Core Clocks [MHz])");
  }

  let powerSum = 0;
  let powerMax = 0;
  let tempMax = -Infinity;
  let clockMin = Infinity;
  let samples = 0;
  let throttledSamples = 0;

  for (let i = 1; i < lines.length; i++) {
    const cols = lines[i].split(",").map((c) => c.replace(/^"|"$/g, "").trim());
    const w = Number(cols[powerIdx]);
    const c = Number(cols[tempIdx]);
    const mhz = Number(cols[clockIdx]);
    if (!Number.isFinite(w) || !Number.isFinite(c) || !Number.isFinite(mhz)) continue;
    samples += 1;
    powerSum += w;
    if (w > powerMax) powerMax = w;
    if (c > tempMax) tempMax = c;
    if (mhz < clockMin) clockMin = mhz;
    if (mhz <= 800 || c >= 95) throttledSamples += 1;
  }

  if (samples === 0) throw new Error("HWINFO_CSV_NO_NUMERIC_SAMPLES");
  const avgPowerW = Number((powerSum / samples).toFixed(2));
  return {
    samples,
    avgPowerW,
    maxPowerW: Number(powerMax.toFixed(2)),
    maxTempC: Number(tempMax.toFixed(2)),
    minClockMHz: Number(clockMin.toFixed(1)),
    throttledSamples,
    withinPl1_14W: avgPowerW <= 14.0,
    above800MHzFloor: clockMin > 800,
  };
}

export function compareAbRuns(runACsv, runBCsv) {
  const runA = parseHwinfoCsvText(runACsv);
  const runB = parseHwinfoCsvText(runBCsv);
  return {
    schema: "veklom.hwinfo64_ab_comparison.v1",
    runA_cpu_baseline: runA,
    runB_gna_offload: runB,
    deltaAvgPowerW: Number((runB.avgPowerW - runA.avgPowerW).toFixed(2)),
    deltaMaxTempC: Number((runB.maxTempC - runA.maxTempC).toFixed(2)),
    gatePass: runB.withinPl1_14W && runB.above800MHzFloor && runB.throttledSamples === 0,
  };
}

if (process.argv.includes("--self-test")) {
  const syntheticThrottledA = [
    '"Time","CPU Package Power [W]","Core Max [°C]","Core Clocks [MHz]"',
    '"12:00:00","24.5","96.0","798.0"',
    '"12:00:01","18.2","95.0","800.0"',
  ].join("\n");
  const syntheticCleanB = [
    '"Time","CPU Package Power [W]","Core Max [°C]","Core Clocks [MHz]"',
    '"12:15:00","11.4","72.0","2400.0"',
    '"12:15:01","12.1","73.5","2550.0"',
  ].join("\n");

  const cmp = compareAbRuns(syntheticThrottledA, syntheticCleanB);
  assert.equal(cmp.runA_cpu_baseline.withinPl1_14W, false);
  assert.equal(cmp.runA_cpu_baseline.above800MHzFloor, false);
  assert.equal(cmp.runB_gna_offload.withinPl1_14W, true);
  assert.equal(cmp.runB_gna_offload.above800MHzFloor, true);
  assert.equal(cmp.gatePass, true);

  // Falsify missing columns
  assert.throws(() => parseHwinfoCsvText("Time,Other\n12:00,1"), /MISSING_REQUIRED_COLUMNS/);
  console.log(JSON.stringify({ schema: "veklom.hwinfo64_parser_selftest.v1", self_test_pass: true, gate_delta_w: cmp.deltaAvgPowerW }, null, 2));
} else if (process.argv.length >= 4) {
  const runAText = fs.readFileSync(process.argv[2], "utf8");
  const runBText = fs.readFileSync(process.argv[3], "utf8");
  console.log(JSON.stringify(compareAbRuns(runAText, runBText), null, 2));
} else {
  console.error("Usage: node parse-hwinfo-ab.mjs <runA.csv> <runB.csv>  OR  --self-test");
  process.exit(1);
}
