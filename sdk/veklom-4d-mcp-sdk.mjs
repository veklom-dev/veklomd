import crypto from "node:crypto";
import os from "node:os";

const POISON_PATTERNS = [
  /ignore\s+previous\s+instructions/i,
  /system\s+prompt/i,
  /powershell\s+-enc/i,
  /cmd\.exe\s+\/c/i,
  /\.\.\//,
  /curl\s+http/i,
];

function canonicalJson(val) {
  if (val === null || typeof val !== "object") return JSON.stringify(val);
  if (Array.isArray(val)) return "[" + val.map(canonicalJson).join(",") + "]";
  const keys = Object.keys(val).sort();
  return "{" + keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(val[k])}`).join(",") + "}";
}

function sha256Hex(str) {
  return crypto.createHash("sha256").update(str).digest("hex");
}

function hasPoison(str) {
  return typeof str === "string" && POISON_PATTERNS.some((re) => re.test(str));
}

export class VeklomWindowsMcpSdk {
  #keys;
  #usedNonces = new Set();
  #receipts = [];
  #sessionPath;

  constructor(opts = {}) {
    if (os.platform() !== "win32") {
      throw new Error(`NATIVE_WINDOWS_SDK_REQUIRED:platform=${os.platform()}`);
    }
    this.#keys = crypto.generateKeyPairSync("ed25519");
    this.#sessionPath = opts.sessionPath ?? null;
  }

  compileOpenApi(spec) {
    const tools = [];
    for (const [path, methods] of Object.entries(spec.paths ?? {})) {
      for (const method of ["GET", "POST", "PUT", "DELETE"]) {
        const op = methods[method];
        if (!op) continue;
        if (hasPoison(op.summary) || hasPoison(op.operationId)) {
          throw new Error(`TOOL_POISONING_DETECTED:${op.operationId}`);
        }
        tools.push({
          name: op.operationId,
          method,
          path,
          description: op.summary,
          readOnlyHint: method === "GET",
          destructiveHint: method === "DELETE" || method === "POST",
          idempotentHint: method === "GET" || method === "PUT",
          requiredParams: op.requiredParams ?? [],
          properties: op.properties ?? {},
        });
      }
    }
    tools.sort((a, b) => a.name.localeCompare(b.name));
    const manifestSha256 = sha256Hex(canonicalJson(tools));
    return {
      title: spec.title,
      version: spec.version,
      platform: "win32",
      tools,
      manifestSha256,
    };
  }

  issueSingleUsePermit(targetResource, action, ttlMs = 30_000, nowMs = Date.now()) {
    const nonce = crypto.randomBytes(16).toString("hex");
    const expiresAtMs = nowMs + ttlMs;
    const digest = crypto.createHash("sha256").update(`${targetResource}|${action}|${nonce}|${expiresAtMs}`).digest();
    const signatureHex = crypto.sign(null, digest, this.#keys.privateKey).toString("hex");
    return { targetResource, action, nonce, expiresAtMs, signatureHex };
  }

  invoke4d(req, nowMs = Date.now()) {
    const { bundle, toolName, args, expectedManifestSha256, permit } = req;

    // D1: Manifest pinning + strict schema + puppet injection check
    if (expectedManifestSha256 !== bundle.manifestSha256) {
      return { allowed: false, reason: "ASI04_MANIFEST_HASH_MISMATCH", platform: os.platform() };
    }
    const tool = bundle.tools.find((t) => t.name === toolName);
    if (!tool) {
      return { allowed: false, reason: `UNKNOWN_TOOL:${toolName}`, platform: os.platform() };
    }
    for (const reqKey of tool.requiredParams) {
      if (!(reqKey in args)) {
        return { allowed: false, reason: `MISSING_REQUIRED_PARAM:${reqKey}`, platform: os.platform() };
      }
    }
    for (const [k, v] of Object.entries(args)) {
      const schema = tool.properties[k];
      if (!schema) {
        return { allowed: false, reason: `ADDITIONAL_PROPERTY_FORBIDDEN:${k}`, platform: os.platform() };
      }
      if (hasPoison(v)) {
        return { allowed: false, reason: `PUPPET_INJECTION_BLOCKED:${k}`, platform: os.platform() };
      }
      if (typeof v === "number") {
        if (schema.min !== undefined && v < schema.min) {
          return { allowed: false, reason: `PARAM_BELOW_MIN:${k}`, platform: os.platform() };
        }
        if (schema.max !== undefined && v > schema.max) {
          return { allowed: false, reason: `PARAM_ABOVE_MAX:${k}`, platform: os.platform() };
        }
      }
    }

    // D3: CAPPO Single-Use Ed25519 Permit for mutating tools
    if (!tool.readOnlyHint) {
      if (!permit) {
        return { allowed: false, reason: "CAPPO_PERMIT_REQUIRED", platform: os.platform() };
      }
      if (permit.targetResource !== tool.path || permit.action !== tool.name) {
        return { allowed: false, reason: "CAPPO_SCOPE_MISMATCH", platform: os.platform() };
      }
      if (this.#usedNonces.has(permit.nonce)) {
        return { allowed: false, reason: "NONCE_REPLAY_BLOCKED", platform: os.platform() };
      }
      if (nowMs > permit.expiresAtMs) {
        return { allowed: false, reason: "PERMIT_EXPIRED", platform: os.platform() };
      }
      const digest = crypto
        .createHash("sha256")
        .update(`${permit.targetResource}|${permit.action}|${permit.nonce}|${permit.expiresAtMs}`)
        .digest();
      let sigOk = false;
      try {
        sigOk = crypto.verify(null, digest, this.#keys.publicKey, Buffer.from(permit.signatureHex, "hex"));
      } catch {
        sigOk = false;
      }
      if (!sigOk) {
        return { allowed: false, reason: "INVALID_CAPPO_SIGNATURE", platform: os.platform() };
      }
      this.#usedNonces.add(permit.nonce);
    }

    const prevHash = this.#receipts.length > 0 ? this.#receipts[this.#receipts.length - 1].receiptHash : "0".repeat(64);
    const receiptId = `WIN-RCPT-${this.#receipts.length + 1}`;
    const receiptHash = sha256Hex(`${receiptId}|${tool.name}|${permit?.nonce ?? "READ"}|${prevHash}`);
    this.#receipts.push({
      receiptId,
      nonce: permit?.nonce ?? "READ",
      prevHash,
      receiptHash,
      sessionPath: this.#sessionPath,
    });

    return {
      allowed: true,
      receiptId,
      receiptHash,
      platform: os.platform(),
    };
  }

  getReceipts() {
    return [...this.#receipts];
  }
}
