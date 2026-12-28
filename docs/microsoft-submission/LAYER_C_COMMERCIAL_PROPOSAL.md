# VEKLOM — Layer C: Commercial Proposal & Pilot Path

## 1. Three-Tier Commercial Architecture
| Tier | Commercial Role | Current Validation Boundary |
| :--- | :--- | :--- |
| **Governed execution (`veklomd` / CapabilityOS)** | Infrastructure opportunity — deterministic authority, resource admission, and Windows-native evidence | Core mechanisms demonstrated locally and in CI; Authenticode signing, hardware-backed attestation, and live Microsoft tenant connectors remain pending |
| **Agent In A Box** | Accessible product experience — interactive creation studio for developers, teams, educators, and enterprises | Single-session unified loop (`VEKLOM-UNIFIED-SESSION-001`) demonstrated locally against the gateway and Ollama; independent receipt & MCP conformance validation pending |
| **Connected workspaces** | Longer-term platform expansion — multi-user, classroom, and enterprise shared governed workspaces | **Expansion opportunity only**; multi-user collaboration at classroom or enterprise scale is not claimed as demonstrated |

## 2. Potential Target Markets (Not Confirmed Customers)
| Sector | Governance Obstacle | Potential VEKLOM Role |
| :--- | :--- | :--- |
| Major Canadian banks | AI governance, privacy, operational risk | Governed execution with verifiable receipts |
| Government & public sector | Sovereignty, jurisdiction, accountability | Local-first execution & controlled egress |
| Healthcare institutions | Sensitive data & regulated workflows | Evidence-backed authorization & auditability |
| Critical infrastructure | Reliability & operational continuity | Bounded execution & fail-closed admission |
| Multinational enterprises | Legacy complexity & regulated AI rollout | Bridge existing Windows/Azure controls with governed AI |

## 3. Canadian Sovereignty Nuance
VEKLOM supports local-first execution, controlled data movement, and independent audit records aligned with Quebec Law 25 concepts. **Important legal boundary:** local processing and Canadian hosting alone do **not** establish complete legal sovereignty. Corporate ownership, contractual jurisdiction, administrative access, subprocessors, and applicable laws must also be addressed with customer legal teams.

## 4. Recommended Entry Point: One Narrow Controlled Pilot
Rather than targeting a broad enterprise-wide rollout upfront, VEKLOM proposes a single, tightly scoped pilot with **one regulated organization**:
1. Select **one** specific AI workload currently delayed by a documented security, privacy, or resource-governance blocker.
2. Deploy `veklomd` + `ResonantGenesis.NativeSdk` (signed via CI prior to pilot) alongside the customer's existing Windows/Microsoft controls.
3. Measure pre-defined pass/fail criteria: authorization enforcement, resource admission safety under contention, tamper-evident receipt verification, and zero unapproved egress.
4. Use verified pilot results as the basis for broader Microsoft ecosystem evaluation.

## 5. Microsoft Partnership Ladder (Distinct Programs — Sequenced)
| Order | Program | Role | VEKLOM Status |
| :--- | :--- | :--- | :--- |
| 1 | **Microsoft AI Cloud Partner Program** | Formal partner entry | Enrollment pending |
| 2 | **Microsoft for Startups** | Technical/commercial startup support | Pending application |
| 3 | **ISV Success & Microsoft Marketplace** | Readiness, discovery & transactable offers | Post-signing / post-enrollment |
| 4 | **Azure IP Co-Sell & Certified Software** | Joint field collaboration *(not outsourced sales)* & validation | Future eligibility target |
| 5 | **MISA** | Nomination-only security ecosystem membership | Future eligibility (requires published Marketplace offer & ≥2 qualifying integrations) |

## 6. Ownership & Commercial Responsibility
- **VEKLOM owns**: Product, engineering, customer relationships, sales execution, delivery commitments, and legal/compliance obligations.
- **Microsoft role (if eligible)**: Potential ecosystem credibility, technical guidance, Marketplace distribution, and field collaboration multiplier — **not** guaranteed revenue, guaranteed customers, or assumption of VEKLOM's sales or legal obligations.
