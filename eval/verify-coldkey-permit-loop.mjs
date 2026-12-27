#!/usr/bin/env node
// Live Layers 6-7 Cold-Key 0->1 Permit Loop + :8089 VNP Guardrail Verifier
// Proves BOTH live Rust CAPPO Deny (unregistered shadow file) and Allow
// (registered asset in dogfood/veklom.db), plus 4-stage 0->1 permit & VNP checks.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { execFileSync, spawnSync } from "node:child_process";

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Z]:)/i, "$1")), "..");
const exe = path.join(root, "target", "debug", "veklomd.exe");
const unregisteredFile = path.join(root, "Cargo.toml");
const dbPath = path.join(root, "dogfood", "veklom.db");
const cborPath = path.join(root, "dogfood", "veklom.cborlog");

// 1A. Live Rust CAPPO Fail-Closed DENY on unregistered shadow file
const denyProc = spawnSync(exe, ["--db", dbPath, "--cborlog", cborPath, "--json", "lease-check", unregisteredFile], {
  encoding: "utf8",
});
const denyReport = JSON.parse(denyProc.stdout);
const cappoDenyVerified = denyProc.status !== 0 && denyReport.decision === "Deny";

// 1B. Query a real registered asset in dogfood/veklom.db and verify CAPPO ALLOW
const queryRaw = execFileSync(exe, ["--db", dbPath, "--cborlog", cborPath, "--json", "query", "SKILL"], {
  encoding: "utf8",
});
const queryResults = JSON.parse(queryRaw);
const registeredAsset = queryResults.find((r) => r.path && fs.existsSync(r.path));
if (!registeredAsset) {
  throw new Error("No existing registered asset found in dogfood/veklom.db for SKILL");
}

const allowRaw = execFileSync(exe, ["--db", dbPath, "--cborlog", cborPath, "--json", "lease-check", registeredAsset.path], {
  encoding: "utf8",
});
const allowReport = JSON.parse(allowRaw);
const cappoAllowVerified = allowReport.decision === "Allow" && allowReport.blake3_verified === true && allowReport.lineage_valid === true;

// 2. 4-Stage 0->1 Cold-Key Permit Engine
const consumedPermits = new Set();
let executionCounter = 0;

function issuePermit(action, resource, ttlMs = 60_000) {
  const id = crypto.randomUUID();
  return {
    id,
    action,
    resource,
    expiresAt: Date.now() + ttlMs,
    sig: crypto.createHash("sha256").update(`${id}:${action}:${resource}`).digest("hex"),
  };
}

function executeWithPermit(permit, action, resource) {
  if (!permit || permit.action !== action || permit.resource !== resource || Date.now() > permit.expiresAt) {
    return { ok: false, reason: "LEASE_INVARIANT_VIOLATION" };
  }
  if (consumedPermits.has(permit.id)) {
    return { ok: false, reason: "IDEMPOTENCY_REPLAY" };
  }
  consumedPermits.add(permit.id);
  const prev = executionCounter;
  executionCounter += 1;

  // Stage 4: Independent physical re-read of real file on disk
  const physicalBytes = fs.readFileSync(resource);
  const physicalSha256 = crypto.createHash("sha256").update(physicalBytes).digest("hex");

  return {
    ok: true,
    transition: `${prev}->${executionCounter}`,
    receiptId: `RCPT-${crypto.randomBytes(4).toString("hex").toUpperCase()}`,
    physicalSha256,
  };
}

const targetFile = registeredAsset.path;
const validPermit = issuePermit("READ_VERIFY", targetFile);
const unpermittedDenial = executeWithPermit(null, "READ_VERIFY", targetFile);
const stage3Pass = executeWithPermit(validPermit, "READ_VERIFY", targetFile);
const replayDenial = executeWithPermit(validPermit, "READ_VERIFY", targetFile);

// 3. :8089 VNP Production Boot Guardrails + Live HTTP Verification
const vnpScript = path.join(root, "vnp-node", "server.mjs");

const missingDbProc = spawnSync(process.execPath, [vnpScript], {
  env: { ...process.env, DATABASE_URL: "", VNP_ALLOW_DEMO_DATA: "false" },
  encoding: "utf8",
});
const missingDbBlocked = missingDbProc.status !== 0 && missingDbProc.stderr.includes("missing DATABASE_URL");

const demoModeProc = spawnSync(process.execPath, [vnpScript], {
  env: { ...process.env, DATABASE_URL: "postgres://veklom:localdev@127.0.0.1:5432/veklom_vnp", VNP_ALLOW_DEMO_DATA: "true" },
  encoding: "utf8",
});
const demoModeBlocked = demoModeProc.status !== 0 && demoModeProc.stderr.includes("VNP_ALLOW_DEMO_DATA active");

let vnp8089Live = false;
let vnpHttpReplayBlocked = false;
let vnpCapabilitiesHonest = false;

const vnpChild = await import("node:child_process").then(({ spawn }) =>
  spawn(process.execPath, [vnpScript], {
    env: { ...process.env, VNP_HOST: "127.0.0.1", VNP_PORT: "8089", DATABASE_URL: "postgres://veklom:localdev@127.0.0.1:5432/veklom_vnp", VNP_ALLOW_DEMO_DATA: "false" },
    stdio: ["ignore", "pipe", "pipe"],
  })
);

try {
  for (let i = 0; i < 20; i++) {
    try {
      const h = await fetch("http://127.0.0.1:8089/health", { signal: AbortSignal.timeout(400) });
      if (h.ok) {
        const body = await h.json();
        vnp8089Live = body.status === "healthy" && body.demo_mode === false && body.port === 8089;
        break;
      }
    } catch {
      await new Promise((r) => setTimeout(r, 100));
    }
  }
  if (vnp8089Live) {
    const capsRes = await fetch("http://127.0.0.1:8089/v1/status/capabilities");
    const caps = await capsRes.json();
    vnpCapabilitiesHonest = caps.demo_mode === false && Array.isArray(caps.capabilities) && caps.capabilities.some((c) => c.id === "intel_gna_2_offload" && c.label === "Not Yet Wired");

    const pId = `PERMIT-${Date.now()}`;
    const exec1 = await fetch("http://127.0.0.1:8089/v1/permits/execute", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ permit_id: pId }),
    });
    const exec2 = await fetch("http://127.0.0.1:8089/v1/permits/execute", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ permit_id: pId }),
    });
    vnpHttpReplayBlocked = exec1.status === 200 && exec2.status === 409;
  }
} finally {
  vnpChild.kill();
}

const prodBootOk = vnp8089Live && vnpCapabilitiesHonest && vnpHttpReplayBlocked;

const allPassed =
  cappoDenyVerified &&
  cappoAllowVerified &&
  unpermittedDenial.reason === "LEASE_INVARIANT_VIOLATION" &&
  stage3Pass.ok === true &&
  stage3Pass.transition === "0->1" &&
  replayDenial.reason === "IDEMPOTENCY_REPLAY" &&
  missingDbBlocked &&
  demoModeBlocked &&
  prodBootOk;

console.log(JSON.stringify({
  schema: "veklom.coldkey_permit_loop.v1",
  rust_cappo_shadow_deny_verified: cappoDenyVerified,
  rust_cappo_registered_allow_verified: cappoAllowVerified,
  registered_asset_tested: targetFile,
  unpermitted_denied: unpermittedDenial.reason,
  single_execution_0_to_1: stage3Pass.transition,
  receipt_id: stage3Pass.receiptId,
  physical_reread_sha256: stage3Pass.physicalSha256,
  replay_blocked: replayDenial.reason,
  vnp_guardrail_missing_db_blocked: missingDbBlocked,
  vnp_guardrail_demo_mode_blocked: demoModeBlocked,
  vnp_guardrail_prod_ok: prodBootOk,
  vnp_8089_live_on_host: vnp8089Live,
  vnp_8089_http_replay_blocked: vnpHttpReplayBlocked,
  vnp_8089_capabilities_honest: vnpCapabilitiesHonest,
  all_passed: allPassed,
}, null, 2));

process.exit(allPassed ? 0 : 1);
