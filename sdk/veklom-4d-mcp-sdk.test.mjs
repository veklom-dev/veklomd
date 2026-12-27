import assert from "node:assert/strict";
import { VeklomWindowsMcpSdk } from "./veklom-4d-mcp-sdk.mjs";

const sdk = new VeklomWindowsMcpSdk();

const bundle = sdk.compileOpenApi({
  title: "Windows Endpoint Control API",
  version: "1.0.0",
  paths: {
    "/v1/power/profile": {
      GET: {
        operationId: "get_power_profile",
        summary: "Read current Windows power profile",
      },
      POST: {
        operationId: "set_power_profile",
        summary: "Set balanced Windows power profile",
        requiredParams: ["watts"],
        properties: { watts: { type: "number", min: 12, max: 28 } },
      },
    },
  },
});

assert.equal(bundle.platform, "win32");
assert.equal(bundle.tools.length, 2);

// Read-only tool succeeds without permit
const readRes = sdk.invoke4d({
  bundle,
  toolName: "get_power_profile",
  args: {},
  expectedManifestSha256: bundle.manifestSha256,
});
assert.equal(readRes.allowed, true);
assert.equal(readRes.platform, "win32");

// Mutating tool without permit is blocked
const noPermit = sdk.invoke4d({
  bundle,
  toolName: "set_power_profile",
  args: { watts: 25 },
  expectedManifestSha256: bundle.manifestSha256,
});
assert.equal(noPermit.allowed, false);
assert.equal(noPermit.reason, "CAPPO_PERMIT_REQUIRED");

// Puppet injection blocked
const permit = sdk.issueSingleUsePermit("/v1/power/profile", "set_power_profile");
const puppet = sdk.invoke4d({
  bundle,
  toolName: "set_power_profile",
  args: { watts: "powershell -enc AAAA" },
  expectedManifestSha256: bundle.manifestSha256,
  permit,
});
assert.equal(puppet.allowed, false);
assert.equal(puppet.reason, "PUPPET_INJECTION_BLOCKED:watts");

// Valid permit succeeds once and blocks replay
const ok = sdk.invoke4d({
  bundle,
  toolName: "set_power_profile",
  args: { watts: 25 },
  expectedManifestSha256: bundle.manifestSha256,
  permit,
});
assert.equal(ok.allowed, true);
assert.equal(ok.receiptId, "WIN-RCPT-2");

const replay = sdk.invoke4d({
  bundle,
  toolName: "set_power_profile",
  args: { watts: 25 },
  expectedManifestSha256: bundle.manifestSha256,
  permit,
});
assert.equal(replay.allowed, false);
assert.equal(replay.reason, "NONCE_REPLAY_BLOCKED");

console.log("VEKLOM_WINDOWS_4D_MCP_SDK_PASS", JSON.stringify({ receipts: sdk.getReceipts().length, platform: ok.platform }));
