# `veklomd` — VEKLOM Windows-Native Trust Layer

> **In one sentence:** VEKLOM (`veklomd`) is a lightweight (**~11.5 MB RSS**) Windows-native trust layer that builds on existing **NTFS, TPM 2.0, Authz, and Visual Studio** capabilities to generate verifiable AI-era provenance and attestation receipts—**without kernel drivers, admin rights, or cloud dependencies.**

---

## The Problem (15-Second Brief)

As AI coding agents, MCP servers, and local models move onto Windows 11 developer laptops, enterprises and engineering leaders are hitting the same unanswered question:

> **"How do we know what happened on this machine, who caused it, and whether we can trust it?"**

Today, teams are stuck between two bad choices:
- **Blind spots:** Hidden AI/agent control-plane files (`.gemini`, `.copilot`, `.cursor`, `SKILL.md`, `mcp_config.json`) sit outside default Windows Search scope, duplicate silently, and run without hardware-backed receipts.
- **Bloat & risk:** Heavy third-party agents and kernel minifilters burn scarce RAM on 16 GB enterprise laptops, clash with Smart App Control, and try to rebuild primitives Windows already ships.

## Our Positioning: Build on Windows, Never Against It

We do **not** replace Microsoft's platform—we extend it strictly from unprivileged Ring-3:

- **We complement Windows Search** (`ISearchQueryHelper` + IFilters keep standard documents; `veklomd` covers hidden AI/dev control-plane files and BLAKE3 duplicate collapse).
- **We leverage TPM 2.0** (`MS_PLATFORM_CRYPTO_PROVIDER` + `tbs.dll` seal RFC 8785 health & provenance receipts in real hardware).
- **We respect Smart App Control & Authz** (zero kernel drivers, zero cross-process memory poking, zero UAC, ready for Microsoft Artifact Signing).
- **We extend Visual Studio 2026** (drop-in 11-line read-only `.mcp.json` sidecar + 192-byte working-set-safe `VirtualLock`).

---

## Start Here: 4 Open Co-Design Seams (Where Microsoft Engineers Shape v1.0)

`veklomd` is intentionally framed as a **Working Reference Prototype (v0.1)** with four open integration seams so Windows, Security, and Visual Studio teams can guide the exact contract:
1. **Windows Search (`ISearchQueryHelper`) Handoff Boundary** — cleanest AQS/SQL split without duplicating index I/O.
2. **TPM 2.0 Consent & Attestation Schema** — aligning JOSE `PS256` receipts, Entra Conditional Access claims, or TBS Enhanced Authorization.
3. **Visual Studio 2026 MCP & `PreToolUse` Hook Surface** — which read-only signals matter most in daily Copilot Agent Mode workflows.
4. **Enterprise Distribution & Signing** — Microsoft Artifact Signing, `.vsix`/MSIX packaging, and Intune/Group Policy conventions.

Full details & candid mutual next steps: **[HANDOFF_EVIDENCE_BUNDLE.md](HANDOFF_EVIDENCE_BUNDLE.md)** · **[LICENSE_AND_BOUNDARIES.md](LICENSE_AND_BOUNDARIES.md)** · **[VEKLOM in 60 Seconds (1-Page Visual Brief)](VEKLOM_IN_60_SECONDS.html)** · **[Cut A: 55s Cinema Auto-Zoom Proof Studio (`en-CA`/`fr-CA`)](eval/VEKLOM_60S_VIDEO_STUDIO.html)** · **[Cut B: 60s Executive 5-Question Knockout Studio (`en-CA`/`fr-CA`)](eval/VEKLOM_CUT_B_5Q_STUDIO.html)**

---

## 60-Second Zero-Touch Evaluation (Zero Code Changes Required)

- **1-Click Spatial UI (Recommended for Visual Evaluators):** Double-click **[LAUNCH_VEKLOM_COMMAND_FACTORY.cmd](LAUNCH_VEKLOM_COMMAND_FACTORY.cmd)** (or run `node command-factory/server.mjs` and open `http://127.0.0.1:47900`). Launches the **CapCut-style Zero-Tab Spatial Stage** with COOP/COEP double-buffered `SharedArrayBuffer` (`RCPT-1410`), Slot A (Engineering) ⇄ Slot B (Plain-English Operator) live flipping, 4 pure-CSS drafting-grid themes, 28-second onboarding, Zone-1 Admin-Pinned `E-STOP` (`HTTP 423`), and live `veklomd.exe` TPM 2.0 / NTFS USN / Win32 Authz telemetry (`en-CA` & `fr-CA`).
- **1-Command Headless CLI Evaluator:**

```powershell
# 1-command isolated evaluator (bilingual en-CA / fr-CA doctor + TPM receipt + MCP + live USN + 401 gate + auto-cleanup)
.\eval\evaluate-veklomd.ps1

# Bilingual host readiness & TPM-signed receipt (Canadian English & Québécois French)
veklomd doctor --deep-tpm --sign-receipt
veklomd doctor --lang fr-CA --sign-receipt

# Unified sovereign daemon & read-only stdio MCP server
veklomd serve --watch-root C:\Users\veklom\.gemini\config
veklomd mcp
```

### Zero-Dependency Node.js / TypeScript SDK

```js
import { VeklomClient } from './sdk/veklom-client.mjs';

const client = VeklomClient.fromSessionFile('C:\\Users\\veklom\\.veklom\\veklom.db');
const status = await client.status();
const results = await client.query('SKILL.md', { limit: 5, dedupe: true });
client.close();
```

---

## Everything Included in This Evaluation Package

| Component | File | Purpose |
| :--- | :--- | :--- |
| **1-Page Visual Brief (Start Here)** | [`VEKLOM_IN_60_SECONDS.html`](VEKLOM_IN_60_SECONDS.html) | Bilingual (`en-CA`/`fr-CA`) 1-page visual workflow, 5 reviewer Q&As, real TPM receipt & Print-to-PDF |
| **Co-Design RFC & Live Proof** | [`HANDOFF_EVIDENCE_BUNDLE.md`](HANDOFF_EVIDENCE_BUNDLE.md) | Problem statement, 4 Open Co-Design Seams, live ProBook hardware proofs, and mutual next steps |
| **Ownership & Known Limits** | [`LICENSE_AND_BOUNDARIES.md`](LICENSE_AND_BOUNDARIES.md) | Plain-English "Who Owns What", evaluation vs. commercial/co-sell terms, and 5 honest restrictions |
| **1-Command Evaluator** | [`eval/evaluate-veklomd.ps1`](eval/evaluate-veklomd.ps1) | 60-second isolated Windows verification (zero host changes, cleans up after itself) |
| **45-Second Proof Script** | [`eval/DEMO_VIDEO_SCRIPT.md`](eval/DEMO_VIDEO_SCRIPT.md) | Shot-by-shot visual walkthrough script for quick-cut engineering review |
| **Typed SDK + Wire Test** | [`sdk/veklom-client.mjs`](sdk/veklom-client.mjs) / [`.d.ts`](sdk/veklom-client.d.ts) | Zero-dependency ESM/TS client with `veklomd.session.json` auto-discovery (`1/1` live protocol test) |
| **Visual Studio 2026 Sidecar** | [`visual-studio/.mcp.json`](visual-studio/.mcp.json) / [`README.md`](visual-studio/README.md) | Portable drop-in read-only MCP sidecar for Visual Studio 2026 / Copilot Agent Mode |
| **Public Windows CI** | [`.github/workflows/windows-ci.yml`](.github/workflows/windows-ci.yml) | Reproducible `windows-latest` build (`-D warnings`), Rust + SDK tests, and live evaluator run |

## Local authority diagnostics and Windows deployment

The local lease-check command and veklom_evaluate_lease MCP tool report asset integrity only. This is a breaking change for clients that expected an Allow decision, issue time or usable lease identifier. A matching file returns local_checks_passed=true, authority_state=OutcomeUnknown, decision=Deny, execution_authorized=false, lease_id=null and ttl_seconds=0. A failed check reports Denied or a tool error. The CLI exits nonzero on denial. Use the exact registered path. MCP accepts only path. The deprecated CLI policy override always fails.

Only CAPPO may issue a CapabilityLease. Do not turn an assessment ID, file digest, ownership field, receipt or local check result into permission.

For Windows setup use PowerShell 7.5+ and keep Deployment.ps1 beside both scripts. Supply -BinaryPath pointing at an approved, access-controlled signed build, -ApprovedSha256 and -PublisherThumbprint from independent release records. Both scripts accept -DryRun to preview paths without validating or installing the binary. Use -WatchRoot with a specific directory for register-task.ps1. Never point it at a volume root. Test scripts/Test-Deployment.ps1 before installation.

Close clients before editing their settings. install-mcp.ps1 expects ordinary JSON and may reformat it. It updates each client separately and keeps a sibling .tmp.bak copy of existing configurations. Treat backups as sensitive. On partial failure check each client, restore the matching backup only if no intervening edits occurred, or remove just the newly added veklomd entry. For task removal follow docs/CLEAN_MACHINE_ACCEPTANCE_CHECKLIST.md.

## Corporate Identity, License & Verification Status

- **Legal Entity:** Veklom Inc. (Canada — federal CBCA `#1846466-9`, [https://veklom.com](https://veklom.com))
- **License:** **Apache-2.0** (preserved in [`LICENSE`](./LICENSE); see also [`SECURITY.md`](./SECURITY.md), [`CONTRIBUTING.md`](./CONTRIBUTING.md), and [`veklom.yaml`](./veklom.yaml))
- **Security Contact:** `security@veklom.com`

| Surface | Status | Scope |
|---|---|---|
| Rust compile & unit tests | `VERIFIED_LOCAL` / `OPEN_SIGNING_GATE` | On Windows hosts with Smart App Control enabled, unsigned local test binaries may be blocked by OS policy |
| Hosted CI workflows | `CI_CONFIGURED` | `.github/workflows/windows-ci.yml`, `linux-ci.yml`, `artifact-signing-ci.yml`, `vgs-004.yml` |
| Authenticode EV code signing & TPM attestation | `OPEN_HARDWARE_GATE` | Production EV signing and independent clean-host TPM attestation remain open gates |
| Corporate legal review | `OPEN_LEGAL_GATE` | `approved_for_publication: false` in `veklom.yaml` pending counsel sign-off |
