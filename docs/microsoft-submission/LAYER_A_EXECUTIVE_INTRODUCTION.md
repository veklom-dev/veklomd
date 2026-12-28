# VEKLOM: Governed AI Execution and Verifiable Evidence for Windows

*Layer A — Executive Introduction (Microsoft Partner & Program Eligibility Review)*

## 1. The Enterprise Problem
Regulated organizations (banking, public sector, healthcare, critical infrastructure, and multinational enterprises) increasingly want to adopt AI on Windows and Azure, but frequently delay or restrict specific workloads when they cannot verify *what* executed, *under which authority*, and *within what resource envelope*.

## 2. Commercial Opportunity
VEKLOM aims to reduce governance-related barriers to enterprise AI adoption, potentially enabling additional workloads across Windows, Azure, and Microsoft's developer ecosystem. Rather than replacing Windows, Azure, Defender, Sentinel, or Entra, VEKLOM adds a complementary governed execution and evidence layer built on native Windows operating-system capabilities.

## 3. Proposed Solution
VEKLOM is developing a Windows-native execution governance platform that introduces a deterministic authority layer between AI-generated intent and permitted execution:

- **Windows-native foundation (`veklomd`)**: Uses existing operating-system primitives for unprivileged filesystem delta tracking, access checks, shared-memory IPC, and resource admission gating.
- **Developer integration (Visual Studio 2026 & GitHub Copilot)**: Exposes governed evaluation and policy-validation tools over Model Context Protocol (MCP) directly inside the IDE.
- **Interactive & studio runtime (`Agent In A Box` / `Command Factory`)**: Decoupled creative and operational surfaces sharing an evidence-oriented session contract.

## 4. Demonstrated Capabilities (Current Baseline)
- **Visual Studio 2026 interactive MCP (`VEKLOM-VS2026-E2E-001`)**: Live GitHub Copilot Agent Mode discovered `VeklomGateway`, invoked `veklom_seked_evaluate`, invoked `veklom_validate_contract` (rejecting a prohibited `kernel.driver.load` request with `CONTRACT_API_VIOLATION`), and persisted across sessions with zero configuration edits (`28 / 28` indexed evidence files verified).
- **Hosted Windows CI (`v0.7.4` / `401f6e6`)**: Both Windows CI workflows passed and produced SHA-256-indexed build artifacts associated with identified source commits.
- **Physical Windows 11 Pro host parity**: Native Windows API tests and TPM 2.0 provider readiness verified on an HP ProBook 440 G8; resource admission selected its configured degraded operating tier under observed memory pressure.
- **Unified studio/gateway session (`VEKLOM-UNIFIED-SESSION-001`)**: `7 / 7` live checks passed across the local gateway, `Agent In A Box`, and Ollama.

*Detailed hashes, commit-to-test lineage, test matrices, and explicit assurance boundaries are provided in **Layer B (`LAYER_B_TECHNICAL_EVIDENCE.md`)** and **Layer C (`LAYER_C_COMMERCIAL_PROPOSAL.md`)**.*

## 5. What Remains Under Validation
VEKLOM is not claiming to have solved enterprise AI governance at scale. Remaining work includes:

- Independent cryptographic receipt verification, independent MCP `2026-07-28` conformance validation, and multi-user collaboration scale.
- Live tenant integrations with Microsoft Sentinel, Defender for Endpoint, Entra ID, and Security Copilot (none claimed by this package).
- CI Authenticode / Azure Trusted Signing and signed Velopack packaging.
- Clean second-host Windows 11 reproduction, post-reboot idle HWiNFO64 baseline, WDK/PREVAIL `eBPF` runtime deployment, and regulated customer pilots.

## 6. Microsoft Program Sequencing & Specific Ask
VEKLOM is requesting an initial technical and partner-program eligibility assessment — not waived criteria or direct sales ownership — in program order:

1. **Microsoft AI Cloud Partner Program**
2. **Microsoft for Startups**
3. **ISV Success and Marketplace readiness**
4. **Future Azure IP Co-Sell and Certified Software eligibility**
5. **Future MISA eligibility** (nomination-only; requires published Marketplace offer and qualifying integrations)
