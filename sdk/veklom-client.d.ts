export interface VeklomSessionDescriptor {
  pid: number;
  addr: string;
  cap_token: string;
  shm_section: string | null;
  watch_root: string | null;
  db_path: string;
}

export interface VeklomDaemonStatus {
  status: number;
  rss_mb: number;
  wal_read_pool_size: number;
  sqlite_handle_age_s: number;
  sqlite_rotations: number;
  usn_enabled: boolean;
  watch_root: string | null;
  usn_cycles: number;
  usn_assets_ingested: number;
  shm_section: string | null;
  shm_events_processed: number;
  tpm_busy: boolean;
  tpm_events_submitted: number;
  tpm_events_sealed: number;
  tpm_strikes: number;
  tpm_rejected_ram_503: number;
  tpm_last_sign_ms: number;
  ram_gate_tier: string;
  avail_phys_gb: number;
}

export interface VeklomQueryOptions {
  assetType?: string | null;
  limit?: number;
  dedupe?: boolean;
}

export function discoverSession(dbOrSessionPath: string): VeklomSessionDescriptor;

export class VeklomClient {
  constructor(opts: { host?: string; port?: number; capToken: string });
  static fromSessionFile(dbOrSessionPath: string): VeklomClient;
  connect(): Promise<void>;
  send<T = Record<string, unknown>>(op: string, params?: Record<string, unknown>): Promise<T>;
  status(): Promise<VeklomDaemonStatus>;
  query(q: string, opts?: VeklomQueryOptions): Promise<Record<string, unknown>>;
  signEpochAsync(): Promise<Record<string, unknown>>;
  shutdown(): Promise<{ status: number; detail: string }>;
  close(): void;
}
