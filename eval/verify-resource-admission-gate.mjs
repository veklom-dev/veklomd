#!/usr/bin/env node
// VEKLOM-RAG-ATP-001: Three-Scenario Qualification Harness for Pre-Inference Resource Admission Gate
// Check #22 in RUN_ALL_VERIFICATIONS.ps1

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = join(__dirname, "..");
import { existsSync } from "node:fs";
const debugExe = join(rootDir, "target", "debug", "veklomd.exe");
const releaseExe = join(rootDir, "target", "release", "veklomd.exe");
const exePath = process.env.VEKLOMD_EXE || (existsSync(releaseExe) ? releaseExe : debugExe);
const testPort = 47899;
const baseUrl = `http://127.0.0.1:${testPort}`;

async function waitForHealth(timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(`${baseUrl}/v1/resource/status`);
      if (r.ok) return await r.json();
    } catch {
      // Wait for daemon bind
    }
    await new Promise((res) => setTimeout(res, 150));
  }
  throw new Error(`Timed out waiting for ${baseUrl}/v1/resource/status`);
}

async function postChat(body) {
  const r = await fetch(`${baseUrl}/v1/chat/completions`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const json = await r.json();
  return { status: r.status, json };
}

async function main() {
  const proc = spawn(exePath, ["sanctuary", "--addr", `127.0.0.1:${testPort}`], {
    stdio: ["ignore", "pipe", "pipe"],
  });

  try {
    // 0. Live resource status endpoint
    const status = await waitForHealth();
    assert.equal(status.snapshot.schema, "veklom.resource_snapshot.v1");
    assert.equal(status.snapshot.telemetry_available, true, "Live GlobalMemoryStatusEx must succeed on Windows");
    assert.ok(status.snapshot.total_memory_mb > 1024, "Expected real total RAM > 1024 MB");
    assert.equal(status.policy.system_reserve_mb, 1536, "Expected provisional 1536 MB reserve");

    const baseMessages = [{ role: "user", content: "VEKLOM-RAG-ATP-001 admission probe" }];

    // 1. Scenario A: Healthy host -> EXECUTE
    const sA = await postChat({
      model: "veklom-governed",
      messages: baseMessages,
      requested_memory_bytes: 256 * 1024 * 1024,
      estimated_duration_ms: 500,
      deadline_ms: 5000,
      allow_fallback: false,
      admission_fixture: {
        total_memory_mb: 16100,
        available_memory_mb: 6144,
        cpu_utilization_pct: 25.0,
        active_inference_workloads: 0,
      },
    });
    assert.equal(sA.status, 200, `Scenario A expected 200, got ${sA.status}`);
    assert.equal(sA.json.resource_admission.schema, "veklom.resource_admission.v1");
    assert.equal(sA.json.resource_admission.decision, "EXECUTE");
    assert.equal(sA.json.resource_admission.execution_started, true);
    assert.equal(sA.json.assurance_levels.execution_started, true);

    // 2. Scenario B1: Constrained (fallback NOT authorized) -> DEFER (429)
    const sB1 = await postChat({
      model: "veklom-governed",
      messages: baseMessages,
      requested_memory_bytes: 512 * 1024 * 1024,
      estimated_duration_ms: 500,
      deadline_ms: 5000,
      allow_fallback: false,
      admission_fixture: {
        total_memory_mb: 16100,
        available_memory_mb: 1700,
        cpu_utilization_pct: 60.0,
        active_inference_workloads: 0,
      },
    });
    assert.equal(sB1.status, 429, `Scenario B1 expected 429, got ${sB1.status}`);
    assert.equal(sB1.json.decision, "DEFER");
    assert.equal(sB1.json.execution_started, false);
    assert.equal(sB1.json.workload_execution_verified, false);

    // 3. Scenario B2: Constrained (fallback authorized) -> FALLBACK (200, contract preserved, no heavy model)
    const sB2 = await postChat({
      model: "veklom-governed",
      messages: baseMessages,
      requested_memory_bytes: 512 * 1024 * 1024,
      estimated_duration_ms: 500,
      deadline_ms: 5000,
      allow_fallback: true,
      admission_fixture: {
        total_memory_mb: 16100,
        available_memory_mb: 1700,
        cpu_utilization_pct: 60.0,
        active_inference_workloads: 0,
      },
    });
    assert.equal(sB2.status, 200, `Scenario B2 expected 200, got ${sB2.status}`);
    assert.equal(sB2.json.resource_admission.decision, "FALLBACK");
    assert.equal(sB2.json.resource_admission.contract_preserved, true);
    assert.equal(sB2.json.execution_backend, "contract_preserving_fallback");
    assert.equal(sB2.json.resource_admission.execution_started, false);
    assert.equal(sB2.json.resource_admission.workload_execution_verified, false);

    // 4. Scenario C: Exhausted (30 MB free RAM, 99.98% CPU, 45s deadline matching ProBook G8 contention) -> REJECT (503)
    const sC = await postChat({
      model: "veklom-governed",
      messages: baseMessages,
      requested_memory_bytes: 512 * 1024 * 1024,
      estimated_duration_ms: 500,
      deadline_ms: 45000,
      allow_fallback: true,
      admission_fixture: {
        total_memory_mb: 16100,
        available_memory_mb: 30,
        cpu_utilization_pct: 99.98,
        cpu_recent_avg_pct: 99.98,
        cpu_sample_count: 23,
        active_inference_workloads: 0,
      },
    });
    assert.equal(sC.status, 503, `Scenario C expected 503, got ${sC.status}`);
    assert.equal(sC.json.decision, "REJECT");
    assert.equal(sC.json.error.code, "HOST_MEMORY_EXHAUSTED");
    assert.equal(sC.json.execution_started, false);
    assert.equal(sC.json.workload_execution_verified, false);

    // 4b. Rolling CPU contention protection (single dip to 72%, rolling avg 99.77%) -> DEFER (429)
    const sCpu = await postChat({
      model: "veklom-governed",
      messages: baseMessages,
      requested_memory_bytes: 256 * 1024 * 1024,
      estimated_duration_ms: 500,
      deadline_ms: 45000,
      allow_fallback: false,
      admission_fixture: {
        total_memory_mb: 16100,
        available_memory_mb: 6144,
        cpu_utilization_pct: 72.0,
        cpu_recent_avg_pct: 99.77,
        cpu_sample_count: 6,
        active_inference_workloads: 0,
      },
    });
    assert.equal(sCpu.status, 429, `Rolling CPU contention expected 429, got ${sCpu.status}`);
    assert.equal(sCpu.json.error.code, "CPU_SATURATED_DEFER");
    assert.equal(sCpu.json.execution_started, false);

    // 4c. Observed latency history deadline rejection (77,402 ms vs 45,000 ms deadline) -> REJECT (503)
    const sHist = await postChat({
      model: "veklom-governed",
      messages: baseMessages,
      requested_memory_bytes: 256 * 1024 * 1024,
      estimated_duration_ms: 500,
      deadline_ms: 45000,
      allow_fallback: false,
      admission_fixture: {
        total_memory_mb: 16100,
        available_memory_mb: 6144,
        cpu_utilization_pct: 25.0,
        cpu_recent_avg_pct: 25.0,
        cpu_sample_count: 6,
        observed_latency_p95_ms: 77402,
        observed_latency_samples: 3,
        active_inference_workloads: 0,
      },
    });
    assert.equal(sHist.status, 503, `Latency history deadline expected 503, got ${sHist.status}`);
    assert.equal(sHist.json.error.code, "DEADLINE_UNSATISFIABLE_HISTORY");
    assert.equal(sHist.json.execution_started, false);

    // 5. Missing telemetry -> fail closed (503)
    const sMissing = await postChat({
      model: "veklom-governed",
      messages: baseMessages,
      requested_memory_bytes: 64 * 1024 * 1024,
      estimated_duration_ms: 250,
      deadline_ms: 5000,
      allow_fallback: true,
      admission_fixture: {
        telemetry_available: false,
      },
    });
    assert.equal(sMissing.status, 503, `Missing telemetry expected 503, got ${sMissing.status}`);
    assert.equal(sMissing.json.error.code, "TELEMETRY_UNAVAILABLE_FAIL_CLOSED");
    assert.equal(sMissing.json.execution_started, false);

    // 6. Recovery check without OS/daemon restart -> EXECUTE again
    const sRec = await postChat({
      model: "veklom-governed",
      messages: baseMessages,
      requested_memory_bytes: 256 * 1024 * 1024,
      estimated_duration_ms: 500,
      deadline_ms: 5000,
      allow_fallback: false,
      admission_fixture: {
        total_memory_mb: 16100,
        available_memory_mb: 6144,
        cpu_utilization_pct: 22.0,
        active_inference_workloads: 0,
      },
    });
    assert.equal(sRec.status, 200, `Recovery check expected 200, got ${sRec.status}`);
    assert.equal(sRec.json.resource_admission.decision, "EXECUTE");
    assert.equal(sRec.json.resource_admission.execution_started, true);

    console.log(
      JSON.stringify(
        {
          check: "VEKLOM-RAG-ATP-001",
          status: "PASS",
          live_host_total_memory_mb: status.snapshot.total_memory_mb,
          live_host_available_memory_mb: status.snapshot.available_memory_mb,
          scenarios: {
            healthy_execute: { http: sA.status, decision: sA.json.resource_admission.decision, execution_started: sA.json.resource_admission.execution_started },
            constrained_defer: { http: sB1.status, decision: sB1.json.decision, execution_started: sB1.json.execution_started },
            constrained_fallback: { http: sB2.status, decision: sB2.json.resource_admission.decision, contract_preserved: sB2.json.resource_admission.contract_preserved, backend: sB2.json.execution_backend },
            exhausted_30mb_reject: { http: sC.status, decision: sC.json.decision, code: sC.json.error.code, execution_started: sC.json.execution_started },
            rolling_cpu_99_77_defer: { http: sCpu.status, code: sCpu.json.error.code, execution_started: sCpu.json.execution_started },
            latency_history_77402ms_reject: { http: sHist.status, code: sHist.json.error.code, execution_started: sHist.json.execution_started },
            missing_telemetry_fail_closed: { http: sMissing.status, code: sMissing.json.error.code },
            recovery_without_restart: { http: sRec.status, decision: sRec.json.resource_admission.decision, execution_started: sRec.json.resource_admission.execution_started },
          },
        },
        null,
        2
      )
    );
  } finally {
    proc.kill();
  }
}

main().catch((err) => {
  console.error("FAIL:", err);
  process.exit(1);
});
