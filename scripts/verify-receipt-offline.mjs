#!/usr/bin/env node
/**
 * VEKLOM Strike 3 — Standalone Full RFC 8785 Offline Receipt Verifier
 * Zero network imports/calls (`node:fs`, `node:crypto` only).
 *
 * Security Separation Model (4 independent booleans):
 *   1. signatureValid               - SHA-256(JCS(payload)) === canonical_jcs_sha256 AND RSA-SHA256 signature verifies
 *   2. signerReportedHardwareBacked - Untrusted self-reported claim from receipt.hardwareBacked
 *   3. hardwareOriginAttested       - True ONLY when a parseable hardware_origin_attestation object is present
 *   4. attestationVerified          - True ONLY when that attestation chain is cryptographically verified offline
 *                                     (NEVER inferred from signerReportedHardwareBacked)
 */
import fs from "node:fs";
import crypto from "node:crypto";

function compareUtf16CodeUnits(a, b) {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const ca = a.charCodeAt(i);
    const cb = b.charCodeAt(i);
    if (ca !== cb) return ca - cb;
  }
  return a.length - b.length;
}

function escapeJcsString(s) {
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const cu = s.charCodeAt(i);
    // Reject lone UTF-16 surrogates (RFC 8785 / I-JSON requires valid Unicode scalar values)
    if (cu >= 0xd800 && cu <= 0xdbff) {
      if (i + 1 >= s.length) {
        throw new Error("RFC 8785 forbids lone high surrogate in string");
      }
      const low = s.charCodeAt(i + 1);
      if (low < 0xdc00 || low > 0xdfff) {
        throw new Error("RFC 8785 forbids unpaired high surrogate in string");
      }
      out += s[i] + s[i + 1];
      i++;
      continue;
    }
    if (cu >= 0xdc00 && cu <= 0xdfff) {
      throw new Error("RFC 8785 forbids lone low surrogate in string");
    }

    switch (cu) {
      case 0x08:
        out += "\\b";
        break;
      case 0x09:
        out += "\\t";
        break;
      case 0x0a:
        out += "\\n";
        break;
      case 0x0c:
        out += "\\f";
        break;
      case 0x0d:
        out += "\\r";
        break;
      case 0x22:
        out += '\\"';
        break;
      case 0x5c:
        out += "\\\\";
        break;
      default:
        if (cu < 0x20) {
          out += "\\u" + cu.toString(16).padStart(4, "0");
        } else {
          out += s[i];
        }
    }
  }
  out += '"';
  return out;
}

function formatJcsNumber(val) {
  if (!Number.isFinite(val)) {
    throw new Error("RFC 8785 forbids NaN or Infinity");
  }
  if (Object.is(val, -0) || val === 0) {
    return "0";
  }
  // ECMAScript Number::toString matches RFC 8785 Section 3.2.2.3
  return JSON.stringify(val);
}

export function canonicalizeJcs(value) {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") return formatJcsNumber(value);
  if (t === "string") return escapeJcsString(value);
  if (Array.isArray(value)) {
    const items = new Array(value.length);
    for (let i = 0; i < value.length; i++) {
      if (value[i] === undefined) {
        throw new Error("RFC 8785 forbids undefined in array");
      }
      items[i] = canonicalizeJcs(value[i]);
    }
    return "[" + items.join(",") + "]";
  }
  if (t === "object") {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort(compareUtf16CodeUnits);
    const parts = new Array(keys.length);
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i];
      parts[i] = escapeJcsString(k) + ":" + canonicalizeJcs(value[k]);
    }
    return "{" + parts.join(",") + "}";
  }
  throw new Error(`Unsupported JSON type for RFC 8785 JCS: ${t}`);
}

export function runJcsSelfTest() {
  const vectors = [
    {
      name: "test_jcs_utf8_and_numbers",
      input: { msg: "€100 ΔC≡0", neg_zero: -0.0, epoch: 150.0 },
      expected: '{"epoch":150,"msg":"€100 ΔC≡0","neg_zero":0}',
    },
    {
      name: "test_jcs_utf16_key_order",
      input: { "\uE000": 1, "\u{10000}": 2 },
      expected: '{"\u{10000}":2,"\uE000":1}',
    },
    {
      name: "nested_objects_arrays_and_control_escapes",
      input: {
        z: [true, null, -0, 1e21, '\b\t\n\f\r"\\\u0001'],
        a: { c: 2, b: 1 },
      },
      expected: '{"a":{"b":1,"c":2},"z":[true,null,0,1e+21,"\\b\\t\\n\\f\\r\\"\\\\\\u0001"]}',
    },
    {
      name: "challenger_ecmascript_floats",
      input: {
        a: 1e21,
        b: 1e-7,
        c: 1.23e-10,
        d: 5e-324,
        e: 1.7976931348623157e308,
        f: 2.2250738585072014e-308,
        g: 1e23,
        h: 0.3,
        i: 0.1 + 0.2,
        j: 1e20,
        k: 1e-6,
      },
      expected:
        '{"a":1e+21,"b":1e-7,"c":1.23e-10,"d":5e-324,"e":1.7976931348623157e+308,"f":2.2250738585072014e-308,"g":1e+23,"h":0.3,"i":0.30000000000000004,"j":100000000000000000000,"k":0.000001}',
    },
  ];

  for (const vec of vectors) {
    const actual = canonicalizeJcs(vec.input);
    if (actual !== vec.expected) {
      throw new Error(
        `JCS vector mismatch (${vec.name}):\n  expected: ${vec.expected}\n  actual:   ${actual}`
      );
    }
  }
  return { ok: true, vectors_passed: vectors.length };
}

export function verifyReceiptObject(receipt) {
  const signerReportedHardwareBacked = receipt?.hardwareBacked === true;
  const rawAtt = receipt?.hardware_origin_attestation ?? null;
  const hasAnyAttestation = rawAtt !== null && rawAtt !== undefined;
  const hasNonEmptyString = (obj, key) =>
    typeof obj[key] === "string" && obj[key].trim().length > 0;
  const hardwareOriginAttested = Boolean(
    hasAnyAttestation &&
      typeof rawAtt === "object" &&
      !Array.isArray(rawAtt) &&
      (hasNonEmptyString(rawAtt, "quote") ||
        hasNonEmptyString(rawAtt, "ak_certificate_pem") ||
        hasNonEmptyString(rawAtt, "attestation_type"))
  );
  // Offline cryptographic verification of hardware-origin attestation chains (e.g., EK/AK cert chain + TPM2_Quote)
  // is NEVER inferred from signerReportedHardwareBacked and fails closed until an explicit offline chain verifier succeeds.
  const attestationVerified = false;

  const base = {
    schema: receipt?.schema ?? null,
    receipt_id: receipt?.receipt_id ?? null,
    signer_mode: receipt?.signer_mode ?? null,
    algorithm: receipt?.algorithm ?? null,
    signatureValid: false,
    signerReportedHardwareBacked,
    hardwareOriginAttested,
    attestationVerified,
    canonicalJcsSha256Match: false,
    detail: "",
  };

  if (!receipt || typeof receipt !== "object") {
    base.detail = "Receipt must be a JSON object";
    return base;
  }
  if (receipt.schema !== "veklom.execution_receipt.v1") {
    base.detail = `Unsupported receipt schema: ${String(receipt.schema)}`;
    return base;
  }
  if (receipt.payload === undefined) {
    base.detail = "Missing receipt.payload";
    return base;
  }
  if (typeof receipt.canonical_jcs_sha256 !== "string" || !/^[0-9a-fA-F]{64}$/.test(receipt.canonical_jcs_sha256)) {
    base.detail = "Missing or malformed canonical_jcs_sha256";
    return base;
  }

  let jcsBytes;
  try {
    jcsBytes = Buffer.from(canonicalizeJcs(receipt.payload), "utf8");
  } catch (err) {
    base.detail = `RFC 8785 JCS canonicalization failed: ${err.message}`;
    return base;
  }

  const computedDigestHex = crypto.createHash("sha256").update(jcsBytes).digest("hex");
  if (computedDigestHex !== receipt.canonical_jcs_sha256.toLowerCase()) {
    base.detail = `canonical_jcs_sha256 mismatch: expected ${receipt.canonical_jcs_sha256.toLowerCase()}, computed ${computedDigestHex}`;
    return base;
  }
  base.canonicalJcsSha256Match = true;

  if (typeof receipt.public_key_pem !== "string" || !receipt.public_key_pem.includes("BEGIN PUBLIC KEY")) {
    base.detail = "Missing or invalid SPKI public_key_pem (unsigned or malformed receipt)";
    return base;
  }
  if (
    typeof receipt.signature_hex !== "string" ||
    receipt.signature_hex.length === 0 ||
    receipt.signature_hex.length % 2 !== 0 ||
    !/^[0-9a-fA-F]+$/.test(receipt.signature_hex)
  ) {
    base.detail = "Missing or invalid signature_hex (unsigned or malformed receipt)";
    return base;
  }

  try {
    const sigBytes = Buffer.from(receipt.signature_hex, "hex");
    const keyObj = crypto.createPublicKey(receipt.public_key_pem);
    const keyType = keyObj.asymmetricKeyType;

    if (keyType === "rsa" || keyType === "rsa-pss") {
      const modulusBits = keyObj.asymmetricKeyDetails?.modulusLength ?? 0;
      const expectedBytes = Math.ceil(modulusBits / 8);
      if (expectedBytes <= 0 || sigBytes.length !== expectedBytes) {
        base.signatureValid = false;
        base.detail = `Invalid RSA signature length: expected ${expectedBytes} bytes, got ${sigBytes.length}`;
        return base;
      }
      base.signatureValid = crypto.verify("sha256", jcsBytes, keyObj, sigBytes) === true;
    } else if (keyType === "ed25519") {
      if (sigBytes.length !== 64) {
        base.signatureValid = false;
        base.detail = `Invalid Ed25519 signature length: expected 64 bytes, got ${sigBytes.length}`;
        return base;
      }
      base.signatureValid = crypto.verify(null, jcsBytes, keyObj, sigBytes) === true;
    } else {
      base.signatureValid = false;
      base.detail = `Unsupported public key type: ${String(keyType)}`;
      return base;
    }

    base.detail = base.signatureValid
      ? `Signature verified offline via RFC 8785 JCS + ${keyType.toUpperCase()} (${String(receipt.signer_mode)})`
      : "Cryptographic signature verification failed (tampered or wrong key)";
  } catch (err) {
    base.signatureValid = false;
    base.detail = `crypto.verify error: ${err.message}`;
  }

  if (hasAnyAttestation) {
    base.detail += hardwareOriginAttested
      ? "; hardware_origin_attestation present but offline cryptographic attestation verification failed closed (attestationVerified=false)"
      : "; malformed or unstructured hardware_origin_attestation present (fail closed)";
  }

  return base;
}

function main() {
  const args = process.argv.slice(2);
  if (args.includes("--self-test")) {
    const res = runJcsSelfTest();
    console.log(JSON.stringify({ schema: "veklom.jcs_self_test.v1", ...res }, null, 2));
    process.exit(0);
  }

  let filePath = null;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--file" && args[i + 1]) {
      filePath = args[++i];
    } else if (!args[i].startsWith("-")) {
      filePath = args[i];
    }
  }

  if (!filePath) {
    console.error("Usage: node scripts/verify-receipt-offline.mjs [--file] <receipt.json> | --self-test");
    process.exit(1);
  }

  let raw;
  try {
    raw = fs.readFileSync(filePath, "utf8");
  } catch (err) {
    console.log(
      JSON.stringify(
        {
          signatureValid: false,
          signerReportedHardwareBacked: false,
          hardwareOriginAttested: false,
          attestationVerified: false,
          detail: `Unable to read file ${filePath}: ${err.message}`,
        },
        null,
        2
      )
    );
    process.exit(1);
  }

  let receipt;
  try {
    receipt = JSON.parse(raw.replace(/^\uFEFF/, ""));
  } catch (err) {
    console.log(
      JSON.stringify(
        {
          signatureValid: false,
          signerReportedHardwareBacked: false,
          hardwareOriginAttested: false,
          attestationVerified: false,
          detail: `Invalid JSON: ${err.message}`,
        },
        null,
        2
      )
    );
    process.exit(1);
  }

  const result = verifyReceiptObject(receipt);
  console.log(JSON.stringify(result, null, 2));

  const hasRawAttestation =
    receipt?.hardware_origin_attestation !== null && receipt?.hardware_origin_attestation !== undefined;
  const pass =
    result.signatureValid === true && (!hasRawAttestation || result.attestationVerified === true);
  process.exit(pass ? 0 : 1);
}

const isCli =
  typeof process !== "undefined" &&
  Array.isArray(process.argv) &&
  process.argv[1] &&
  (process.argv[1].endsWith("verify-receipt-offline.mjs") ||
    process.argv[1].replace(/\\/g, "/").endsWith("/verify-receipt-offline.mjs"));

if (isCli) {
  main();
}
