#!/usr/bin/env node
/**
 * VEKLOM Strike 3 — Offline Artifact Signing CI Workflow & Metadata Validator
 * Validates .github/workflows/artifact-signing-ci.yml, windows-ci.yml, linux-ci.yml,
 * and packaging/artifact-signing/metadata.json with zero network calls or external deps.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");

const signingWorkflowPath = path.join(repoRoot, ".github", "workflows", "artifact-signing-ci.yml");
const windowsCiPath = path.join(repoRoot, ".github", "workflows", "windows-ci.yml");
const linuxCiPath = path.join(repoRoot, ".github", "workflows", "linux-ci.yml");
const metadataPath = path.join(repoRoot, "packaging", "artifact-signing", "metadata.json");

const checks = [];
let failed = false;

function assertCheck(id, condition, detail) {
  checks.push({ id, passed: Boolean(condition), detail });
  if (!condition) {
    failed = true;
  }
}

function validateYamlBasic(text, label) {
  const lines = text.split(/\r?\n/);
  const tabLines = [];
  let inBlockScalar = false;
  let blockIndent = 0;

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const lineNo = i + 1;
    if (/^\s*$/.test(raw) || /^\s*#/.test(raw)) continue;

    const indentMatch = raw.match(/^(\s*)/);
    const indent = indentMatch ? indentMatch[1] : "";
    if (indent.includes("\t")) {
      tabLines.push(lineNo);
    }
    const indentLen = indent.length;

    if (inBlockScalar) {
      if (indentLen > blockIndent) {
        continue;
      }
      inBlockScalar = false;
    }

    const trimmed = raw.trim();
    if (/[|>][+-]?$/.test(trimmed)) {
      inBlockScalar = true;
      blockIndent = indentLen;
    }
  }

  assertCheck(
    `${label}_yaml_no_tab_indentation`,
    tabLines.length === 0,
    tabLines.length === 0
      ? "No tab characters in YAML indentation"
      : `Tab indentation found at lines: ${tabLines.join(", ")}`
  );

  for (const key of ["name:", "on:", "jobs:"]) {
    const re = new RegExp(`^${key}`, "m");
    assertCheck(
      `${label}_yaml_top_level_${key.replace(":", "")}`,
      re.test(text),
      `Top-level key ${key} present`
    );
  }
}

const signingYaml = fs.readFileSync(signingWorkflowPath, "utf8");
const windowsYaml = fs.readFileSync(windowsCiPath, "utf8");
const linuxYaml = fs.readFileSync(linuxCiPath, "utf8");
const metadataRaw = fs.readFileSync(metadataPath, "utf8");

validateYamlBasic(signingYaml, "artifact_signing_ci");
validateYamlBasic(windowsYaml, "windows_ci");
validateYamlBasic(linuxYaml, "linux_ci");

// 1. Verify all 6 Azure OIDC & Trusted Signing inputs are mapped into job env
const requiredEnvMappings = [
  ["AZURE_CLIENT_ID", "secrets.AZURE_CLIENT_ID"],
  ["AZURE_TENANT_ID", "secrets.AZURE_TENANT_ID"],
  ["AZURE_SUBSCRIPTION_ID", "secrets.AZURE_SUBSCRIPTION_ID"],
  ["ARTIFACT_SIGNING_ENDPOINT", "vars.ARTIFACT_SIGNING_ENDPOINT"],
  ["ARTIFACT_SIGNING_ACCOUNT", "vars.ARTIFACT_SIGNING_ACCOUNT"],
  ["ARTIFACT_SIGNING_PROFILE", "vars.ARTIFACT_SIGNING_PROFILE"],
];

for (const [envVar, sourceExpr] of requiredEnvMappings) {
  const re = new RegExp(`${envVar}:\\s*\\$\\{\\{\\s*${sourceExpr.replace(".", "\\.")}\\s*\\}\\}`);
  assertCheck(
    `env_mapping_${envVar}`,
    re.test(signingYaml),
    `Job env maps ${envVar} -> ${sourceExpr}`
  );
}

// 2. Verify azure/login@v3 and azure/artifact-signing-action@v2 are gated on all 6 env vars
function extractStepBlock(yamlText, stepNameSubstring) {
  const lines = yamlText.split(/\r?\n/);
  const startIdx = lines.findIndex((l) => l.includes(`name: ${stepNameSubstring}`));
  if (startIdx === -1) return "";
  const collected = [lines[startIdx]];
  for (let i = startIdx + 1; i < lines.length; i++) {
    if (/^\s*-\s+(name:|uses:)/.test(lines[i])) break;
    collected.push(lines[i]);
  }
  return collected.join("\n");
}

const loginBlock = extractStepBlock(signingYaml, "Azure OIDC login");
const signBlock = extractStepBlock(signingYaml, "Sign binaries via Microsoft Artifact Signing");
const verifyBlock = extractStepBlock(signingYaml, "Verify Authenticode signatures");

for (const [stepLabel, block] of [
  ["azure_login", loginBlock],
  ["artifact_signing_action", signBlock],
]) {
  assertCheck(`${stepLabel}_step_present`, block.length > 0, `${stepLabel} step found`);
  for (const [envVar] of requiredEnvMappings) {
    const condRe = new RegExp(`if:\\s*\\$\\{\\{[^\\n]*env\\.${envVar}\\s*!=\\s*''`);
    assertCheck(
      `${stepLabel}_gated_on_${envVar}`,
      condRe.test(block),
      `${stepLabel} if: condition checks env.${envVar} != ''`
    );
  }
}

// 3. Permissions & RFC 3161 signing parameters
assertCheck("permissions_id_token_write", /id-token:\s*write/.test(signingYaml), "permissions.id-token: write present");
assertCheck("action_azure_login_v3", /uses:\s*azure\/login@v3/.test(loginBlock), "uses azure/login@v3");
assertCheck("action_artifact_signing_v2", /uses:\s*azure\/artifact-signing-action@v2/.test(signBlock), "uses azure/artifact-signing-action@v2");
assertCheck("file_digest_sha256", /file-digest:\s*SHA256/.test(signBlock), "file-digest: SHA256");
assertCheck(
  "timestamp_rfc3161_ms",
  /timestamp-rfc3161:\s*http:\/\/timestamp\.acs\.microsoft\.com/.test(signBlock),
  "timestamp-rfc3161: http://timestamp.acs.microsoft.com"
);
assertCheck("timestamp_digest_sha256", /timestamp-digest:\s*SHA256/.test(signBlock), "timestamp-digest: SHA256");
assertCheck(
  "files_folder_filter_includes_sys",
  /files-folder-filter:\s*dll,exe,msix,sys/.test(signBlock),
  "files-folder-filter includes dll,exe,msix,sys"
);

// 4. Hardened Verify Authenticode signatures checks
assertCheck("verify_step_present", verifyBlock.length > 0, "Verify Authenticode signatures step found");
assertCheck(
  "verify_glob_includes_sys",
  verifyBlock.includes("*.exe,*.dll,*.msix,*.sys"),
  "Verification Get-ChildItem includes *.exe,*.dll,*.msix,*.sys"
);
assertCheck(
  "verify_fail_closed_zero_files",
  /\$files\.Count\s*-eq\s*0/.test(verifyBlock) && /throw\s+"/.test(verifyBlock),
  "Fail-closed guard when zero matching artifacts exist"
);
assertCheck(
  "verify_authenticode_status_valid",
  verifyBlock.includes('$sig.Status -ne "Valid"'),
  'Enforces $sig.Status -eq "Valid" check'
);
assertCheck(
  "verify_signtool_pa_v",
  verifyBlock.includes("signtool.exe verify /pa /v"),
  "Enforces signtool.exe verify /pa /v"
);
assertCheck(
  "verify_emits_signing_audit_json",
  verifyBlock.includes("signing-audit.json") &&
    verifyBlock.includes("SIGNED_VALID") &&
    verifyBlock.includes("SIGNING_PENDING") &&
    verifyBlock.includes("CREDENTIALS_REQUIRED"),
  "Emits signing-audit.json with SIGNED_VALID vs SIGNING_PENDING (CREDENTIALS_REQUIRED)"
);
assertCheck(
  "artifact_upload_includes_signing_audit",
  signingYaml.includes("target/release/signing-audit.json"),
  "upload-artifact includes target/release/signing-audit.json"
);

// 5. Metadata.json consistency
let metadata = null;
try {
  metadata = JSON.parse(metadataRaw);
} catch (err) {
  assertCheck("metadata_json_valid", false, `Invalid JSON: ${err.message}`);
}
if (metadata) {
  assertCheck("metadata_json_valid", true, "packaging/artifact-signing/metadata.json parses cleanly");
  for (const field of ["Endpoint", "CodeSigningAccountName", "CertificateProfileName"]) {
    assertCheck(
      `metadata_${field}`,
      typeof metadata[field] === "string" && metadata[field].trim().length > 0,
      `metadata.${field} = ${JSON.stringify(metadata[field])}`
    );
  }
  assertCheck(
    "metadata_endpoint_https",
    typeof metadata.Endpoint === "string" && metadata.Endpoint.startsWith("https://"),
    "metadata.Endpoint uses https://"
  );
}

// 6. --skip live_tpm_receipt_signing parity + per-invocation --locked enforcement across all 3 CI workflows
function extractCargoInvocations(yamlText) {
  const lines = yamlText.split(/\r?\n/);
  const invocations = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const singleRun = line.match(/^(\s*)(?:-\s+)?run:\s*(.+)$/);
    if (singleRun) {
      const cmd = singleRun[2].trim();
      if (cmd !== "|" && cmd !== "|-" && cmd !== ">" && cmd !== ">-") {
        if (/^cargo\s+/.test(cmd)) {
          invocations.push({ line: i + 1, cmd });
        }
        continue;
      }
      const runIndent = singleRun[1].length;
      for (let j = i + 1; j < lines.length; j++) {
        const sub = lines[j];
        if (/^\s*$/.test(sub)) continue;
        const subIndent = (sub.match(/^(\s*)/) || ["", ""])[1].length;
        if (subIndent <= runIndent) break;
        const trimmed = sub.trim();
        if (trimmed.startsWith("#")) continue;
        // Split chained commands on ; or && or ||
        for (const part of trimmed.split(/\s*(?:;|&&|\|\|)\s*/)) {
          const p = part.trim();
          if (/^cargo\s+/.test(p)) {
            invocations.push({ line: j + 1, cmd: p });
          }
        }
      }
    }
  }
  return invocations;
}

for (const [wfName, wfText] of [
  ["artifact-signing-ci.yml", signingYaml],
  ["windows-ci.yml", windowsYaml],
  ["linux-ci.yml", linuxYaml],
]) {
  assertCheck(
    `skip_live_tpm_receipt_signing_${wfName}`,
    wfText.includes("--skip live_tpm_receipt_signing"),
    `${wfName} passes --skip live_tpm_receipt_signing`
  );
  const cargoCalls = extractCargoInvocations(wfText);
  assertCheck(
    `cargo_invocations_present_${wfName}`,
    cargoCalls.length > 0,
    `${wfName} has ${cargoCalls.length} cargo invocation(s)`
  );
  for (let idx = 0; idx < cargoCalls.length; idx++) {
    const call = cargoCalls[idx];
    const hasLocked = /(?:^|\s)--locked(?:\s|$)/.test(call.cmd);
    assertCheck(
      `cargo_locked_${wfName}_line_${call.line}`,
      hasLocked,
      `${wfName}:${call.line} enforces --locked: ${call.cmd}`
    );
  }
}

const summary = {
  schema: "veklom.signing_workflow_validation.v1",
  assurance_label: "USERSPACE-VERIFIED",
  signing_status_without_secrets: "BARE-METAL/EXTERNALLY GATED (CREDENTIALS_REQUIRED)",
  total_checks: checks.length,
  passed_checks: checks.filter((c) => c.passed).length,
  failed_checks: checks.filter((c) => !c.passed).length,
  ok: !failed,
  checks,
};

console.log(JSON.stringify(summary, null, 2));
process.exit(failed ? 1 : 0);
