#!/usr/bin/env node
/**
 * VEKLOM Strike 3 — Black-Box Acceptance, Cross-Language Corpus Parity & Custody Harness
 * Assurance Label: USERSPACE-VERIFIED (external CI secrets & physical attestation chain verification gated separately)
 *
 * Tests Strike 3 observables end-to-end without modifying product source:
 *   1. Workflow & metadata validation (scripts/validate-signing-workflow.mjs)
 *   2. Offline verifier RFC 8785 JCS self-test vectors (scripts/verify-receipt-offline.mjs --self-test)
 *   3. Receipt signing via target/release/veklomd.exe (or debug fallback) sign-receipt (default + --software-only)
 *   4. Offline verification + 4-boolean security separation model
 *   5. Adversarial negative probes (1-byte payload tamper, 1-byte sig flip, forged hw + unverified attestation, null/missing signature)
 *   6. Static network-import isolation audit of scripts/verify-receipt-offline.mjs
 *   7. Single cross-language corpus parity across ALL 3 surfaces:
 *      - Rust CLI: target/release/veklomd.exe verify-receipt --json --file
 *      - Node CLI: scripts/verify-receipt-offline.mjs --file
 *      - Protective Dome HTTP: POST /api/forensics/verify-receipt
 *   8. Stale Cargo.lock acceptance check (cargo check --locked --offline exits 101)
 *   9. Guaranteed temp directory & ephemeral server cleanup on exit
 */
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");
const veklomdReleaseExe = path.join(repoRoot, "target", "release", "veklomd.exe");
const veklomdDebugExe = path.join(repoRoot, "target", "debug", "veklomd.exe");
const veklomdExe = fs.existsSync(veklomdReleaseExe) ? veklomdReleaseExe : veklomdDebugExe;
const workflowValidator = path.join(repoRoot, "scripts", "validate-signing-workflow.mjs");
const offlineVerifier = path.join(repoRoot, "scripts", "verify-receipt-offline.mjs");
const domeRoot = process.env.VEKLOM_DOME_ROOT
  ? path.resolve(process.env.VEKLOM_DOME_ROOT)
  : path.resolve("C:\\Users\\veklom\\Downloads\\veklom-sovereign-perimeter");

function runCmd(cmd, args, cwd = repoRoot) {
  const res = spawnSync(cmd, args, {
    cwd,
    encoding: "utf8",
    windowsHide: true,
  });
  if (res.error) {
    throw new Error(`Failed to spawn ${cmd} ${args.join(" ")}: ${res.error.message}`);
  }
  return {
    status: res.status ?? -1,
    stdout: res.stdout || "",
    stderr: res.stderr || "",
  };
}

function parseJsonStdout(res, label) {
  try {
    return JSON.parse(res.stdout.trim());
  } catch (err) {
    throw new Error(
      `${label} did not emit valid JSON (exit=${res.status}): ${err.message}\nstdout:\n${res.stdout}\nstderr:\n${res.stderr}`
    );
  }
}

function stripJsComments(source) {
  return source
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/(^|[^:\\])\/\/.*$/gm, "$1");
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

async function waitForHttpReady(url, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(url, { signal: AbortSignal.timeout(500) });
      if (r.ok) return;
    } catch {
      // waiting for server bind
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

async function terminateProcess(proc) {
  if (!proc || proc.killed || proc.exitCode !== null) return;
  proc.kill();
  await new Promise((resolve) => {
    const timer = setTimeout(resolve, 2000);
    proc.once("exit", () => {
      clearTimeout(timer);
      resolve();
    });
  });
}

const checks = [];
function recordCheck(id, fn) {
  const detail = fn();
  checks.push({ id, passed: true, ...detail });
}

async function recordAsyncCheck(id, fn) {
  const detail = await fn();
  checks.push({ id, passed: true, ...detail });
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "veklom-strike3-custody-"));
let domeProc = null;

try {
  assert.ok(fs.existsSync(veklomdExe), `Missing binary: ${veklomdExe}`);
  assert.ok(fs.existsSync(workflowValidator), `Missing script: ${workflowValidator}`);
  assert.ok(fs.existsSync(offlineVerifier), `Missing script: ${offlineVerifier}`);

  // 1. Validate GitHub Actions workflow & Trusted Signing metadata
  recordCheck("1_validate_signing_workflow", () => {
    const res = runCmd(process.execPath, [workflowValidator]);
    assert.equal(res.status, 0, `validate-signing-workflow.mjs exited ${res.status}: ${res.stderr}`);
    const body = parseJsonStdout(res, "validate-signing-workflow.mjs");
    assert.equal(body.ok, true, "Workflow validation ok must be true");
    assert.equal(body.failed_checks, 0, "Workflow validation must have 0 failed checks");
    return {
      exit_code: res.status,
      passed_checks: body.passed_checks,
      total_checks: body.total_checks,
    };
  });

  // 2. Run RFC 8785 JCS self-test vectors
  recordCheck("2_verify_receipt_offline_self_test", () => {
    const res = runCmd(process.execPath, [offlineVerifier, "--self-test"]);
    assert.equal(res.status, 0, `verify-receipt-offline.mjs --self-test exited ${res.status}: ${res.stderr}`);
    const body = parseJsonStdout(res, "verify-receipt-offline.mjs --self-test");
    assert.equal(body.ok, true, "JCS self-test ok must be true");
    assert.ok(body.vectors_passed >= 4, `Expected >= 4 JCS vectors, got ${body.vectors_passed}`);
    return {
      exit_code: res.status,
      vectors_passed: body.vectors_passed,
    };
  });

  // 3. Sign receipts in default mode and --software-only mode
  const boundaryPayloadJson =
    '{"nums":[1e21,1e-7,1.23e-10,5e-324,1e20,1e-6],"neg_zero":-0,"msg":"€100","\\uE000":"pua","\\uD800\\uDC00":"astral","controls":"\\b\\t\\n\\f\\r\\"\\\\\\u0001"}';

  const defaultReceiptPath = path.join(tmpDir, "receipt_default.json");
  const swReceiptPath = path.join(tmpDir, "receipt_software.json");

  let defaultReceipt;
  let swReceipt;

  recordCheck("3a_sign_receipt_default_mode", () => {
    const res = runCmd(veklomdExe, [
      "sign-receipt",
      "--json",
      "--payload-json",
      boundaryPayloadJson,
      "--out",
      defaultReceiptPath,
    ]);
    assert.equal(res.status, 0, `veklomd sign-receipt (default) exited ${res.status}: ${res.stderr}`);
    assert.ok(fs.existsSync(defaultReceiptPath), "Default receipt output file must exist");
    defaultReceipt = JSON.parse(fs.readFileSync(defaultReceiptPath, "utf8"));
    assert.equal(defaultReceipt.schema, "veklom.execution_receipt.v1");
    assert.ok(
      ["WINDOWS_TPM2_CNG", "WINDOWS_CNG_SOFTWARE"].includes(defaultReceipt.signer_mode),
      `Unexpected Windows signer_mode: ${defaultReceipt.signer_mode}`
    );
    const expectedHw = defaultReceipt.signer_mode === "WINDOWS_TPM2_CNG";
    assert.equal(
      defaultReceipt.hardwareBacked,
      expectedHw,
      `hardwareBacked (${defaultReceipt.hardwareBacked}) must match signer_mode (${defaultReceipt.signer_mode})`
    );
    assert.equal(defaultReceipt.algorithm, "RSA-2048-PKCS1-SHA256");
    assert.ok(
      typeof defaultReceipt.signature_hex === "string" && /^[0-9a-fA-F]+$/.test(defaultReceipt.signature_hex),
      "Default receipt must include valid hex signature"
    );
    assert.ok(
      typeof defaultReceipt.public_key_pem === "string" &&
        defaultReceipt.public_key_pem.includes("BEGIN PUBLIC KEY"),
      "Default receipt must include SPKI public_key_pem"
    );
    assert.equal(defaultReceipt.hardware_origin_attestation, null);
    return {
      exit_code: res.status,
      binary: path.basename(path.dirname(veklomdExe)) + "/" + path.basename(veklomdExe),
      signer_mode: defaultReceipt.signer_mode,
      hardwareBacked: defaultReceipt.hardwareBacked,
      receipt_id: defaultReceipt.receipt_id,
    };
  });

  recordCheck("3b_sign_receipt_software_only_mode", () => {
    const res = runCmd(veklomdExe, [
      "sign-receipt",
      "--json",
      "--software-only",
      "--payload-json",
      boundaryPayloadJson,
      "--out",
      swReceiptPath,
    ]);
    assert.equal(res.status, 0, `veklomd sign-receipt (--software-only) exited ${res.status}: ${res.stderr}`);
    assert.ok(fs.existsSync(swReceiptPath), "Software-only receipt output file must exist");
    swReceipt = JSON.parse(fs.readFileSync(swReceiptPath, "utf8"));
    assert.equal(swReceipt.schema, "veklom.execution_receipt.v1");
    assert.equal(swReceipt.signer_mode, "WINDOWS_CNG_SOFTWARE");
    assert.equal(swReceipt.hardwareBacked, false);
    assert.equal(swReceipt.algorithm, "RSA-2048-PKCS1-SHA256");
    assert.ok(
      typeof swReceipt.signature_hex === "string" && /^[0-9a-fA-F]+$/.test(swReceipt.signature_hex),
      "Software-only receipt must include valid hex signature"
    );
    assert.equal(swReceipt.hardware_origin_attestation, null);
    return {
      exit_code: res.status,
      signer_mode: swReceipt.signer_mode,
      hardwareBacked: swReceipt.hardwareBacked,
      receipt_id: swReceipt.receipt_id,
    };
  });

  // 4. Verify both receipts offline & enforce 4-boolean separation
  recordCheck("4a_verify_default_receipt_offline", () => {
    const res = runCmd(process.execPath, [offlineVerifier, defaultReceiptPath]);
    assert.equal(res.status, 0, `Expected exit 0 for default receipt, got ${res.status}: ${res.stdout}`);
    const body = parseJsonStdout(res, "verify default receipt");
    assert.equal(body.signatureValid, true);
    assert.equal(body.signerReportedHardwareBacked, defaultReceipt.hardwareBacked);
    assert.equal(body.hardwareOriginAttested, false);
    assert.equal(body.attestationVerified, false);
    return {
      exit_code: res.status,
      signatureValid: body.signatureValid,
      signerReportedHardwareBacked: body.signerReportedHardwareBacked,
      hardwareOriginAttested: body.hardwareOriginAttested,
      attestationVerified: body.attestationVerified,
    };
  });

  recordCheck("4b_verify_software_receipt_offline", () => {
    const res = runCmd(process.execPath, [offlineVerifier, swReceiptPath]);
    assert.equal(res.status, 0, `Expected exit 0 for software receipt, got ${res.status}: ${res.stdout}`);
    const body = parseJsonStdout(res, "verify software receipt");
    assert.equal(body.signatureValid, true);
    assert.equal(body.signerReportedHardwareBacked, false);
    assert.equal(body.hardwareOriginAttested, false);
    assert.equal(body.attestationVerified, false);
    return {
      exit_code: res.status,
      signatureValid: body.signatureValid,
      signerReportedHardwareBacked: body.signerReportedHardwareBacked,
      hardwareOriginAttested: body.hardwareOriginAttested,
      attestationVerified: body.attestationVerified,
    };
  });

  // 5. Adversarial negative probes
  recordCheck("5a_adversarial_1byte_payload_mutation", () => {
    const tampered = structuredClone(swReceipt);
    tampered.payload.msg = "€101";
    const p = path.join(tmpDir, "tampered_payload_1byte.json");
    fs.writeFileSync(p, JSON.stringify(tampered, null, 2), "utf8");

    const res = runCmd(process.execPath, [offlineVerifier, p]);
    assert.equal(res.status, 1, `Expected exit 1 on 1-byte payload tamper, got ${res.status}`);
    const body = parseJsonStdout(res, "tampered payload");
    assert.equal(body.signatureValid, false);
    assert.equal(body.canonicalJcsSha256Match, false);
    return { exit_code: res.status, signatureValid: body.signatureValid };
  });

  recordCheck("5b_adversarial_1byte_signature_flip", () => {
    const tampered = structuredClone(swReceipt);
    const firstByte = parseInt(tampered.signature_hex.slice(0, 2), 16);
    const flippedByte = (firstByte ^ 0x01).toString(16).padStart(2, "0");
    tampered.signature_hex = flippedByte + tampered.signature_hex.slice(2);
    const p = path.join(tmpDir, "tampered_sig_1byte.json");
    fs.writeFileSync(p, JSON.stringify(tampered, null, 2), "utf8");

    const res = runCmd(process.execPath, [offlineVerifier, p]);
    assert.equal(res.status, 1, `Expected exit 1 on 1-byte signature flip, got ${res.status}`);
    const body = parseJsonStdout(res, "tampered signature");
    assert.equal(body.signatureValid, false);
    assert.equal(body.canonicalJcsSha256Match, true);
    return { exit_code: res.status, signatureValid: body.signatureValid };
  });

  recordCheck("5c_adversarial_forged_hw_and_unverified_attestation", () => {
    const forged = structuredClone(swReceipt);
    forged.hardwareBacked = true;
    forged.hardware_origin_attestation = {
      attestation_type: "TPM2_QUOTE",
      quote: "forged",
    };
    const p = path.join(tmpDir, "forged_hw_unverified_attestation.json");
    fs.writeFileSync(p, JSON.stringify(forged, null, 2), "utf8");

    const res = runCmd(process.execPath, [offlineVerifier, p]);
    assert.equal(res.status, 1, `Expected exit 1 when unverified attestation is present, got ${res.status}`);
    const body = parseJsonStdout(res, "forged hw + unverified attestation");
    assert.equal(body.signerReportedHardwareBacked, true);
    assert.equal(body.hardwareOriginAttested, true);
    assert.equal(body.attestationVerified, false);
    return {
      exit_code: res.status,
      signatureValid: body.signatureValid,
      signerReportedHardwareBacked: body.signerReportedHardwareBacked,
      hardwareOriginAttested: body.hardwareOriginAttested,
      attestationVerified: body.attestationVerified,
    };
  });

  recordCheck("5d_adversarial_null_and_missing_signature_unsigned_digest_only", () => {
    const unsignedNull = structuredClone(swReceipt);
    unsignedNull.signer_mode = "UNSIGNED_DIGEST_ONLY";
    unsignedNull.algorithm = "NONE";
    unsignedNull.hardwareBacked = false;
    unsignedNull.signature_hex = null;
    const pNull = path.join(tmpDir, "unsigned_null_sig.json");
    fs.writeFileSync(pNull, JSON.stringify(unsignedNull, null, 2), "utf8");

    const resNull = runCmd(process.execPath, [offlineVerifier, pNull]);
    assert.equal(resNull.status, 1, `Expected exit 1 on null signature_hex, got ${resNull.status}`);
    const bodyNull = parseJsonStdout(resNull, "unsigned null signature_hex");
    assert.equal(bodyNull.signatureValid, false);

    const unsignedMissing = structuredClone(unsignedNull);
    delete unsignedMissing.signature_hex;
    const pMissing = path.join(tmpDir, "unsigned_missing_sig.json");
    fs.writeFileSync(pMissing, JSON.stringify(unsignedMissing, null, 2), "utf8");

    const resMissing = runCmd(process.execPath, [offlineVerifier, pMissing]);
    assert.equal(resMissing.status, 1, `Expected exit 1 on missing signature_hex, got ${resMissing.status}`);
    const bodyMissing = parseJsonStdout(resMissing, "unsigned missing signature_hex");
    assert.equal(bodyMissing.signatureValid, false);

    return {
      null_sig_exit_code: resNull.status,
      missing_sig_exit_code: resMissing.status,
    };
  });

  // 6. Confirm verify-receipt-offline.mjs contains zero network imports or fetch calls
  recordCheck("6_offline_verifier_zero_network_imports", () => {
    const rawSource = fs.readFileSync(offlineVerifier, "utf8");
    const codeOnly = stripJsComments(rawSource);

    const importMatches = [...codeOnly.matchAll(/^\s*import\s+[^;]*?from\s+["']([^"']+)["']/gm)].map(
      (m) => m[1]
    );
    const dynamicImportMatches = [...codeOnly.matchAll(/\bimport\s*\(\s*["']([^"']+)["']\s*\)/g)].map(
      (m) => m[1]
    );
    const requireMatches = [...codeOnly.matchAll(/\brequire\s*\(\s*["']([^"']+)["']\s*\)/g)].map(
      (m) => m[1]
    );
    const allModules = [...importMatches, ...dynamicImportMatches, ...requireMatches];
    const allowedModules = new Set(["node:fs", "node:crypto"]);
    const disallowed = allModules.filter((m) => !allowedModules.has(m));
    assert.deepEqual(disallowed, [], `Unexpected module imports in offline verifier: ${disallowed.join(", ")}`);

    const forbiddenNetworkTokens = [
      /\bhttps?\b/,
      /\bnet\b/,
      /\bfetch\s*\(/,
      /\bdgram\b/,
      /\btls\b/,
      /\bhttp2\b/,
      /\bWebSocket\b/,
      /\bXMLHttpRequest\b/,
    ];
    for (const pattern of forbiddenNetworkTokens) {
      assert.equal(
        pattern.test(codeOnly),
        false,
        `Forbidden network pattern ${pattern} matched in verify-receipt-offline.mjs`
      );
    }

    return {
      imports: allModules,
      forbidden_patterns_matched: 0,
    };
  });

  // 7. Single Cross-Language Corpus Parity across Rust CLI == Node Offline == Dome HTTP
  await recordAsyncCheck("7_cross_language_corpus_parity_rust_node_http", async () => {
    const tsxCli = path.join(domeRoot, "node_modules", "tsx", "dist", "cli.mjs");
    assert.ok(fs.existsSync(tsxCli), `Missing Protective Dome tsx CLI at ${tsxCli}`);

    const port = await getFreePort();
    const baseUrl = `http://127.0.0.1:${port}`;
    const env = { ...process.env, PORT: String(port), VEKLOM_DISABLE_VITE: "1" };
    delete env.VEKLOM_MASTER_KEY;
    delete env.VEKLOM_ADMIN_PASSWORD;

    domeProc = spawn(process.execPath, [tsxCli, "server.ts"], {
      cwd: domeRoot,
      env,
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    });
    await waitForHttpReady(`${baseUrl}/api/health`, 15_000);

    const corpusDir = path.join(tmpDir, "corpus");
    fs.mkdirSync(corpusDir, { recursive: true });

    const swSig = swReceipt.signature_hex;
    const missingSig = structuredClone(swReceipt);
    delete missingSig.signature_hex;

    const mutatedPayload = structuredClone(swReceipt);
    mutatedPayload.payload.msg = "€101";

    const flippedSig = structuredClone(swReceipt);
    flippedSig.signature_hex =
      (parseInt(swSig.slice(0, 2), 16) ^ 0x01).toString(16).padStart(2, "0") + swSig.slice(2);

    const corpus = [
      {
        id: "valid_boundary_software",
        receipt: swReceipt,
        expectPass: true,
        expectSigValid: true,
        expectReporterHw: false,
        expectAttested: false,
        expectAttVerified: false,
      },
      {
        id: "valid_boundary_default_mode",
        receipt: defaultReceipt,
        expectPass: true,
        expectSigValid: true,
        expectReporterHw: defaultReceipt.hardwareBacked,
        expectAttested: false,
        expectAttVerified: false,
      },
      {
        id: "forged_structured_attestation",
        receipt: {
          ...swReceipt,
          hardwareBacked: true,
          hardware_origin_attestation: { quote: "forged", attestation_type: "TPM2_QUOTE" },
        },
        expectPass: false,
        expectSigValid: true,
        expectReporterHw: true,
        expectAttested: true,
        expectAttVerified: false,
      },
      ...[{}, { foo: "bar" }, "not-an-object", ["quote"], 123, true].map((badAtt, idx) => ({
        id: `malformed_attestation_${idx}`,
        receipt: { ...swReceipt, hardware_origin_attestation: badAtt },
        expectPass: false,
        expectSigValid: true,
        expectReporterHw: false,
        expectAttested: false,
        expectAttVerified: false,
      })),
      {
        id: "invalid_sig_leading_space",
        receipt: { ...swReceipt, signature_hex: ` ${swSig}` },
        expectPass: false,
        expectSigValid: false,
        expectReporterHw: false,
        expectAttested: false,
        expectAttVerified: false,
      },
      {
        id: "invalid_sig_trailing_newline",
        receipt: { ...swReceipt, signature_hex: `${swSig}\n` },
        expectPass: false,
        expectSigValid: false,
        expectReporterHw: false,
        expectAttested: false,
        expectAttVerified: false,
      },
      {
        id: "invalid_sig_odd_length",
        receipt: { ...swReceipt, signature_hex: swSig.slice(0, -1) },
        expectPass: false,
        expectSigValid: false,
        expectReporterHw: false,
        expectAttested: false,
        expectAttVerified: false,
      },
      {
        id: "invalid_sig_non_hex",
        receipt: { ...swReceipt, signature_hex: "z".repeat(swSig.length) },
        expectPass: false,
        expectSigValid: false,
        expectReporterHw: false,
        expectAttested: false,
        expectAttVerified: false,
      },
      {
        id: "invalid_sig_null",
        receipt: { ...swReceipt, signature_hex: null },
        expectPass: false,
        expectSigValid: false,
        expectReporterHw: false,
        expectAttested: false,
        expectAttVerified: false,
      },
      {
        id: "invalid_sig_missing",
        receipt: missingSig,
        expectPass: false,
        expectSigValid: false,
        expectReporterHw: false,
        expectAttested: false,
        expectAttVerified: false,
      },
      {
        id: "invalid_sig_truncated",
        receipt: { ...swReceipt, signature_hex: swSig.slice(0, 128) },
        expectPass: false,
        expectSigValid: false,
        expectReporterHw: false,
        expectAttested: false,
        expectAttVerified: false,
      },
      {
        id: "tamper_1byte_payload",
        receipt: mutatedPayload,
        expectPass: false,
        expectSigValid: false,
        expectReporterHw: false,
        expectAttested: false,
        expectAttVerified: false,
      },
      {
        id: "tamper_1byte_signature_flip",
        receipt: flippedSig,
        expectPass: false,
        expectSigValid: false,
        expectReporterHw: false,
        expectAttested: false,
        expectAttVerified: false,
      },
    ];

    for (const vec of corpus) {
      const vecPath = path.join(corpusDir, `${vec.id}.json`);
      fs.writeFileSync(vecPath, JSON.stringify(vec.receipt, null, 2), "utf8");

      // Surface 1: Rust CLI veklomd verify-receipt
      const rustRun = runCmd(veklomdExe, ["verify-receipt", "--json", "--file", vecPath]);
      assert.equal(
        rustRun.status === 0,
        vec.expectPass,
        `[${vec.id}] Rust CLI exit mismatch: expected pass=${vec.expectPass}, got status=${rustRun.status}, stderr=${rustRun.stderr}`
      );
      const rustJson = parseJsonStdout(rustRun, `Rust CLI ${vec.id}`);

      // Surface 2: Node standalone verify-receipt-offline.mjs
      const nodeRun = runCmd(process.execPath, [offlineVerifier, "--file", vecPath]);
      assert.equal(
        nodeRun.status === 0,
        vec.expectPass,
        `[${vec.id}] Node CLI exit mismatch: expected pass=${vec.expectPass}, got status=${nodeRun.status}`
      );
      const nodeJson = parseJsonStdout(nodeRun, `Node CLI ${vec.id}`);

      // Surface 3: Protective Dome HTTP POST /api/forensics/verify-receipt
      const httpRes = await fetch(`${baseUrl}/api/forensics/verify-receipt`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(vec.receipt),
      });
      const httpJson = await httpRes.json();
      assert.equal(
        httpRes.status,
        vec.expectPass ? 200 : 422,
        `[${vec.id}] HTTP status mismatch: got ${httpRes.status}, body=${JSON.stringify(httpJson)}`
      );
      assert.equal(httpJson.overallValid, vec.expectPass, `[${vec.id}] HTTP overallValid mismatch`);

      // Assert exact 4-boolean parity across ALL 3 surfaces
      for (const [surfaceName, obj] of [
        ["rust", rustJson],
        ["node", nodeJson],
        ["http", httpJson],
      ]) {
        assert.equal(obj.signatureValid, vec.expectSigValid, `[${vec.id}] ${surfaceName}.signatureValid mismatch`);
        assert.equal(
          obj.signerReportedHardwareBacked,
          vec.expectReporterHw,
          `[${vec.id}] ${surfaceName}.signerReportedHardwareBacked mismatch`
        );
        assert.equal(
          obj.hardwareOriginAttested,
          vec.expectAttested,
          `[${vec.id}] ${surfaceName}.hardwareOriginAttested mismatch`
        );
        assert.equal(
          obj.attestationVerified,
          vec.expectAttVerified,
          `[${vec.id}] ${surfaceName}.attestationVerified mismatch`
        );
      }
    }

    return {
      corpus_vectors_verified: corpus.length,
      surfaces: ["rust_veklomd_cli", "node_offline_verifier", "dome_http_verify_receipt"],
    };
  });

  // 8. Stale Cargo.lock acceptance check (cargo check --locked --offline must exit non-zero 101)
  recordCheck("8_stale_cargo_lock_fails_locked_check", () => {
    const staleDir = path.join(tmpDir, "stale-cargo-check");
    fs.mkdirSync(path.join(staleDir, "src"), { recursive: true });
    fs.copyFileSync(path.join(repoRoot, "Cargo.toml"), path.join(staleDir, "Cargo.toml"));
    const lockRaw = fs.readFileSync(path.join(repoRoot, "Cargo.lock"), "utf8");
    const tamperedLock = lockRaw.replace(
      /(name\s*=\s*"veklomd"\r?\nversion\s*=\s*")0\.1\.0(")/,
      "$199.99.99$2"
    );
    assert.notEqual(tamperedLock, lockRaw, "Expected Cargo.lock version mutation to match veklomd package entry");
    fs.writeFileSync(path.join(staleDir, "Cargo.lock"), tamperedLock, "utf8");
    fs.writeFileSync(path.join(staleDir, "src", "main.rs"), "fn main() {}\n", "utf8");

    const res = runCmd("cargo", ["check", "--locked", "--offline"], staleDir);
    assert.notEqual(res.status, 0, "Expected cargo check --locked to fail on stale Cargo.lock");
    assert.equal(
      res.status,
      101,
      `Expected cargo exit 101 on stale Cargo.lock, got ${res.status}: ${res.stderr}`
    );
    assert.ok(
      res.stderr.includes("--locked"),
      `Expected --locked refusal message in stderr, got: ${res.stderr}`
    );

    return {
      exit_code: res.status,
      refused_lockfile_update: true,
    };
  });

  const report = {
    schema: "veklom.strike3_custody_acceptance.v1",
    product: "CapabilityOS (veklomd)",
    assurance_label: "USERSPACE-VERIFIED",
    external_gates: [
      "Azure Trusted Signing Authenticode workflow (CREDENTIALS_REQUIRED)",
      "Offline EK/AK hardware-origin attestation chain verification (HARDWARE_REQUIRED)",
    ],
    ok: true,
    total_checks: checks.length,
    passed_checks: checks.length,
    checks,
  };
  console.log(JSON.stringify(report, null, 2));
} finally {
  await terminateProcess(domeProc);
  // 9. Always clean up temp directory
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
