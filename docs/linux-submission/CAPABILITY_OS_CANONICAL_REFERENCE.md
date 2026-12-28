# Veklom Capability OS — Canonical Reference

**Entity:** Veklom Inc. (CBCA `#1846466-9`, Ontario, Canada)  
**Product:** Veklom Capability OS  
**Category:** Consequence Authority Infrastructure (CAI)  
**Baseline:** `reprewindai-dev/veklom-FRONTEND@d3807f391904a35eb45e8f77b0d8c448aaa14cb8`

> Agents are ephemeral. Consequences persist.  
> Models propose. Veklom decides whether reality may change.  
> Experiment with presentation. Never experiment with truth.

## 1. Hard CAI Invariant

```text
AcceptedEffect => Identity ∧ Policy ∧ OperationSpecificAuthority ∧ CurrentTargetState ∧ ExecutionBoundary ∧ DurableEvidence
```

These are **gates**, not a blended score. If any gate fails or is missing, the effect does not proceed.

- `DISCOVERABLE != INVOCABLE`
- `CONNECTED != AUTHORIZED`
- `CAPABILITY PRESENT != EFFECT ALLOWED`
- `EVIDENCE != PERMISSION`

## 2. Canonical Role Separation

| Component | Canonical Responsibility | Must NOT Be Treated As |
|---|---|---|
| **BYOS** | Main backend, authenticated workspace/account/application services | Consequence authority |
| **cAPI / Covenant** | Governed API/MCP connection, discovery, negotiation, integration | Consequence authority |
| **CAPPO** | **Sole consequence authority**, fail-closed authorization, `CapabilityLease` issuance | Generic provider executor only |
| **Lockerphycer** | Secret/key security + enforced execution containment boundary | Policy or authority decision-maker |
| **Gnomledger / PGL** | Durable evidence, provenance, lineage, append-only/hash-linked log | Runtime permission |
| **VNP (Veklom Nexus Protocol)** | Measurement, route/API qualification, telemetry | Authority |
| **GPC** | Intent/import to capability composition / workflow blueprint | Permission issuer |
| **ABIDE** | Blueprint and bounded execution-contract compilation mechanics | Authority |
| **RepoGate** | Repo/capability intake, security and policy gating | Runtime authority |
| **Veklom ID** | Identity and trust evidence | Capability permission |
| **EEE** | Portable execution evidence envelope | Permission |
| **VCGB** | Adversarial conformance / benchmark validation | Runtime authority |
| **x402** | Settlement/payment admission where independently verified | Authentication or authority |

## 3. SEKED vs. CAPPO

- **SEKED:** Separate product/code lineage; may provide policy evaluation, decision input, or contextual policy logic where intentionally integrated.
- **CAPPO:** **Sole** Capability OS consequence authority. Historical frontend SEKED `authority-runs` and `evidence-packs` clients are legacy/quarantined and must not become a second authority or evidence stack.
- **EEE + PGL/Gnomledger:** Canonical execution evidence and provenance.

## 4. Canonical Truth States

| State | Meaning |
|---|---|
| `VERIFIED` | Independent evidence supports the claim |
| `LIVE` | Fresh observed runtime state (reachability alone ≠ `VERIFIED`) |
| `DEGRADED` | Required property/evidence is impaired, but some operation may continue |
| `FAILED` | Required operation or control failed |
| `UNKNOWN` | Veklom cannot reliably know |
| `SIMULATED` | Explicit dry-run/demo only |

Operational object states may also include `BLOCKED`, `EXPIRED`, `REVOKED`, and `CONSUMED`. Missing endpoints or transport failures **must never** render as empty success.

## 5. Canonical Spine & Vertical Slice

**Workspace navigation:** `COMMAND` · `CAPABILITIES` · `WORKFLOWS` · `EXECUTIONS` · `AUTHORITY` · `EVIDENCE` · `MEASURE` · `INFRASTRUCTURE` · `SETTINGS` · `TERMINAL`

**Governed vertical slice:**
1. `POST /api/cappo/v1/exec`
2. `GET /api/cappo/v1/executions/{execution_id}/evidence`
3. `GET /api/cappo/v1/executions/{execution_id}/measurements`
