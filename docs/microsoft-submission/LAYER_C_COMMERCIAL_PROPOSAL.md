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

## 4. Recommended Entry Point: Governed AI-Assisted Development on Windows
**Initial beachhead use case:** Governed AI-assisted development on Windows — where VEKLOM's demonstrated evidence is strongest (GitHub Copilot MCP invocation, deterministic contract rejection, Windows-native API execution, resource admission, and evidence-generation mechanisms). Clinical, safety-critical industrial, and broader regulated markets remain future expansion opportunities.

Rather than targeting an enterprise-wide rollout upfront, VEKLOM proposes a single, tightly scoped pilot with **one organization** facing a workload blocked by a documented governance issue:
1. Select **one** specific AI-assisted development workload currently delayed by a security, privacy, or resource-governance blocker.
2. Deploy `veklomd` + `ResonantGenesis.NativeSdk` (signed via CI prior to pilot) alongside the customer's existing Windows/Microsoft controls.
3. Evaluate against the proposed measurable acceptance criteria below.
4. Use verified pilot results as the basis for broader Microsoft ecosystem evaluation.

### Proposed Pilot Acceptance Criteria *(Target Criteria — Not Demonstrated Enterprise Results)*
| Acceptance Area | Proposed Requirement |
| :--- | :--- |
| **Authorization** | All predefined prohibited-action fixtures rejected |
| **Resource admission** | Defined resource limits enforced under controlled contention |
| **Evidence** | All sampled execution receipts independently verifiable |
| **Egress** | No unauthorized outbound connections during instrumented tests |
| **Recovery** | No loss of committed evidence after controlled restart |
| **Compatibility** | Existing customer security controls remain operational |

### Required Final Pilot Report *(Reusable Commercial Evidence)*
Each completed pilot produces a signed final report containing: approved workload and scope; customer-authorized test environment; policy version and acceptance criteria; execution and rejection evidence; independent receipt verification; observed resource consumption; egress monitoring results; recovery test results; and written customer acceptance or rejection.

### Commercial Models (Two Distinct Tracks)
- **CapabilityOS (enterprise infrastructure):** Platform licensing, governed execution usage, and integration services for regulated enterprises, AI platform operators, industrial software, and public-sector teams.
- **Agent In A Box (broad computing experience):** Individual subscriptions, team licensing, education licensing, and eventual marketplace participation.

### Pilot Commercial Terms *(To Be Negotiated — No Fixed Pricing Invented)*
- Fixed pilot duration and defined deployment scope
- Named customer technical sponsor
- Written acceptance criteria (above, adapted to workload)
- Agreed pilot fee **or** explicitly documented evaluation arrangement
- Data-handling and confidentiality terms
- Exit criteria and production-conversion decision gate

## 5. Microsoft Partnership Ladder (Distinct Programs — Sequenced)
| Order | Program | Role | VEKLOM Status |
| :--- | :--- | :--- | :--- |
| 1 | **Microsoft AI Cloud Partner Program** | Formal partner entry | Enrollment pending |
| 2 | **Microsoft for Startups** | Technical/commercial startup support | Pending application |
| 3 | **ISV Success & Microsoft Marketplace** | Readiness, discovery & transactable offers | Post-signing / post-enrollment |
| 4 | **Azure IP Co-Sell & Certified Software** | Joint field collaboration *(not outsourced sales)* & validation | Future eligibility target |
| 5 | **MISA** | Nomination-only security ecosystem membership | Future eligibility (requires published Marketplace offer & ≥2 qualifying integrations) |

## 6. Ownership, Compliance Allocation & Microsoft Request
- **VEKLOM remains responsible** for its own contractual, product-security, privacy, and legal obligations, as well as product, engineering, customer relationships, sales execution, and delivery commitments.
- **Customers retain** their applicable regulatory responsibilities, with responsibilities allocated through negotiated agreements.
- **Microsoft role (if eligible):** Potential ecosystem credibility, technical guidance, Marketplace distribution, and field collaboration multiplier — **not** guaranteed revenue, guaranteed customers, or assumption of VEKLOM's sales or legal obligations.
- **Specific Microsoft request:** *VEKLOM requests guidance on initial partner enrollment, available technical architecture review resources, Marketplace preparation, and the evidence required to progress toward future security ecosystem and co-sell eligibility.*
