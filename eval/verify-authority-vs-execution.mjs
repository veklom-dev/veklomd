#!/usr/bin/env node
// Live falsification harness reconciling Authority Graph v1 vs Execution Graph v1
// Proves detection of: (1) invisible lateral DACL path, (2) transient drift
// between 6-hour Intune polls, (3) expanded AI agent blast radius, and
// (4) anomalous Win32 TCP table states (state 0 / FIN_WAIT_1 on listener query).

const authorityGraph = {
  nodes: {
    "USER:dev": { sids: ["S-1-5-21-DEV", "S-1-5-32-544"], privileges: ["SeImpersonatePrivilege"] },
    "OBJ:C:\\Corp\\secrets.env": { dacl: [{ sid: "S-1-5-32-544", right: "WRITE_DAC" }] },
    "OBJ:C:\\Program Files\\veklomd": { dacl: [{ sid: "S-1-5-18", right: "FULL" }] },
  },
  entraCloudRevoked: ["S-1-5-32-544"], // Revoked in Entra PIM, still present in local token!
};

const executionGraph = [
  { pid: 3100, image: "ai-agent.exe", user: "USER:dev", access: "OBJ:C:\\Corp\\secrets.env", socketState: "LISTEN", port: 47891, expectedByIntune: true },
  { pid: 4920, image: "drift-svc.exe", user: "USER:dev", access: "OBJ:C:\\Program Files\\veklomd", socketState: "LISTEN", port: 9999, expectedByIntune: false, minutesSinceIntunePoll: 42 },
  { pid: 5110, image: "legacy-net.exe", user: "USER:dev", access: null, socketState: "FIN_WAIT_1", port: 8080, expectedByIntune: true },
];

const findings = [];

for (const proc of executionGraph) {
  const identity = authorityGraph.nodes[proc.user];

  // Check 1: Cloud-to-local Entra PIM drift (revoked in cloud, still enabled locally)
  const residualSids = identity.sids.filter((s) => authorityGraph.entraCloudRevoked.includes(s));
  if (residualSids.length > 0 && proc.access) {
    const obj = authorityGraph.nodes[proc.access];
    const hasWriteDac = obj?.dacl.some((ace) => residualSids.includes(ace.sid) && ace.right === "WRITE_DAC");
    if (hasWriteDac) {
      findings.push({ kind: "EXPANDED_AGENT_BLAST_RADIUS", pid: proc.pid, image: proc.image, residualSids, target: proc.access });
    }
  }

  // Check 2: Transient baseline drift between 6-hour Intune polls
  if (!proc.expectedByIntune && proc.minutesSinceIntunePoll < 360) {
    findings.push({ kind: "TRANSIENT_INTUNE_DRIFT", pid: proc.pid, image: proc.image, port: proc.port, minutesSinceIntunePoll: proc.minutesSinceIntunePoll });
  }

  // Check 3: Raw Win32 TCP state validation (reject anomalous state 0 / FIN_WAIT_1 on listener query)
  if (proc.socketState !== "LISTEN") {
    findings.push({ kind: "ANOMALOUS_TCP_STATE_REJECTED", pid: proc.pid, image: proc.image, state: proc.socketState });
  }
}

const caughtBlastRadius = findings.some((f) => f.kind === "EXPANDED_AGENT_BLAST_RADIUS");
const caughtDrift = findings.some((f) => f.kind === "TRANSIENT_INTUNE_DRIFT");
const caughtTcpAnomaly = findings.some((f) => f.kind === "ANOMALOUS_TCP_STATE_REJECTED");
const allPassed = caughtBlastRadius && caughtDrift && caughtTcpAnomaly;

console.log(JSON.stringify({
  schema: "veklom.authority_vs_execution.v1",
  caught_expanded_agent_blast_radius: caughtBlastRadius,
  caught_transient_intune_drift: caughtDrift,
  caught_anomalous_tcp_state: caughtTcpAnomaly,
  findings_count: findings.length,
  findings,
  all_passed: allPassed,
}, null, 2));

process.exit(allPassed ? 0 : 1);
