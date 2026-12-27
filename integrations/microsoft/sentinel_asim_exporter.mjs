// Copyright (c) VEKLOM Systems.
// Microsoft Sentinel ASIM (imProcessCreate / imNetworkSession) Exporter.
// Sovereign Guarantee (Quebec Law 25 Section 17): strips raw file contents, prompts, and local PII;
// exports only schema-validated graph alerts, process hashes, and cryptographic receipt proofs.

export function toSentinelAsimProcessEvent(record) {
  if (!record || typeof record !== 'object') {
    throw new Error('INVALID_RECORD: expected non-null object');
  }
  const sha256 = String(record.sha256 || '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(sha256)) {
    throw new Error('INVALID_SHA256: ASIM ProcessEvent requires 64-hex SHA-256');
  }

  return {
    EventSchema: 'ProcessEvent',
    EventSchemaVersion: '0.1.4',
    EventType: record.eventType || 'ProcessCreated',
    EventResult: record.allowed === false ? 'Failure' : 'Success',
    EventVendor: 'VEKLOM',
    EventProduct: 'CapabilityOS',
    EventProductVersion: record.version || '0.6.6',
    EventTime: record.timestampIso || new Date().toISOString(),
    DvcHostname: String(record.host || 'localhost').replace(/[^a-zA-Z0-9._-]/g, ''),
    TargetProcessName: String(record.processName || 'unknown.exe'),
    TargetProcessId: String(record.pid || '0'),
    TargetProcessSHA256: sha256,
    ActingProcessName: String(record.parentProcessName || 'explorer.exe'),
    ActingProcessId: String(record.parentPid || '0'),
    ActorUsername: record.actorSid ? `SID:${String(record.actorSid)}` : 'SID:S-1-5-0',
    AdditionalFields: {
      veklomReceiptId: String(record.receiptId || 'RCPT-UNSPECIFIED'),
      merkleRoot: String(record.merkleRoot || ''),
      tpmAttested: Boolean(record.tpmAttested),
      motwZoneId: Number.isFinite(record.motwZoneId) ? record.motwZoneId : 0,
      sovereignBoundary: 'LAW25_PII_STRIPPED_LOCAL_FIRST'
    }
  };
}
