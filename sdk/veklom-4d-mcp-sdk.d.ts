export interface WindowsMcpToolSpec {
  name: string;
  method: "GET" | "POST" | "PUT" | "DELETE";
  path: string;
  description: string;
  readOnlyHint: boolean;
  destructiveHint: boolean;
  idempotentHint: boolean;
  requiredParams: string[];
  properties: Record<string, { type: string; min?: number; max?: number }>;
}

export interface WindowsMcpBundle {
  title: string;
  version: string;
  platform: "win32";
  tools: WindowsMcpToolSpec[];
  manifestSha256: string;
}

export interface CappoWindowsPermit {
  targetResource: string;
  action: string;
  nonce: string;
  expiresAtMs: number;
  signatureHex: string;
}

export class VeklomWindowsMcpSdk {
  constructor(opts?: { sessionPath?: string });
  compileOpenApi(spec: {
    title: string;
    version: string;
    paths: Record<string, Record<string, { operationId: string; summary: string; requiredParams?: string[]; properties?: Record<string, { type: string; min?: number; max?: number }> }>>;
  }): WindowsMcpBundle;
  issueSingleUsePermit(targetResource: string, action: string, ttlMs?: number): CappoWindowsPermit;
  invoke4d(req: {
    bundle: WindowsMcpBundle;
    toolName: string;
    args: Record<string, unknown>;
    expectedManifestSha256: string;
    permit?: CappoWindowsPermit;
  }): {
    allowed: boolean;
    reason?: string;
    receiptId?: string;
    receiptHash?: string;
    platform: NodeJS.Platform;
  };
  getReceipts(): Array<{ receiptId: string; nonce: string; prevHash: string; receiptHash: string }>;
}
