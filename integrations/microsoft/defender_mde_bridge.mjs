// Copyright (c) VEKLOM Systems.
// Microsoft Defender for Endpoint (MDE) Custom Indicator & Alert Evidence Bridge.

export function toMdeThreatIndicator(finding) {
  if (!finding || typeof finding !== 'object') {
    throw new Error('INVALID_FINDING: expected non-null object');
  }
  const sha256 = String(finding.sha256 || '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(sha256)) {
    throw new Error('INVALID_SHA256: MDE Indicator requires 64-hex FileSha256');
  }

  const motwBlocked = Number(finding.motwZoneId || 0) >= 3;
  const severity = finding.severity || (motwBlocked ? 'High' : 'Medium');

  return {
    indicatorValue: sha256,
    indicatorType: 'FileSha256',
    action: finding.action || (motwBlocked ? 'BlockAndRemediate' : 'Audit'),
    severity,
    title: String(finding.title || 'VEKLOM CapabilityOS Policy Drift / Provenance Violation'),
    description: String(
      finding.description ||
        `Detected by CapabilityOS Ring-3 observer (Contract=${finding.contractId || 'DEFAULT'}, Receipt=${finding.receiptId || 'NONE'}).`
    ),
    recommendedActions: finding.recommendedActions || 'Quarantine untrusted MOTW artifact and verify TPM PCR baseline.',
    generateAlert: true,
    application: 'VEKLOM CapabilityOS',
    externalId: String(finding.receiptId || 'RCPT-MDE-001')
  };
}
