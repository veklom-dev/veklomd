# VEKLOM Canonical Deployment & Audit Record (`2026-12-26`)

## 1. Windows 11 Trust Layer (`veklomd`)
- **Source:** `C:\Users\veklom\.gemini\antigravity\scratch\veklomd`
- **Live Dogfood DB:** `dogfood\veklom.db` + `dogfood\veklom.cborlog` (`199` assets, `220` edges, `199/199` `.cborlog` frames valid)
- **RFC 6962 Merkle Root:** `88b600fdae939b4b2153167dae7341a7024412e0a4340811caec72fc2a79ceae` (inclusion + append-only consistency verified)
- **4-State Disk Verification:** `198` unchanged · `1` concurrent (`raftslab.db`) · `0` inaccessible · `0` integrity failures
- **Live `SystemIndex` (`Search.CollatorDSO`):** `5/5` settled `.txt` files retrieved (`18.15 s`) with `SCOPE` predicate
- **Unprivileged NTFS USN Delta:** `live_usn_delta_detects_new_skill` **PASS** (`0.61 s`, zero UAC)
- **TPM 2.0 Silicon:** Nuvoton NPCT75x (`JOSE PS256` `132.0 ms`, `NCRYPT_SILENT_FLAG=true`)
- **Kit:** `docs/MICROSOFT_PARTNER_APPLICATION_KIT.md` (contact: `founder@veklom.com`)

## 2. Canonical Base Sepolia Contracts (`Chain ID 84532`)
- **Broadcast Receipt:** `C:\Users\veklom\Downloads\vekbot-zero-&-veklom-fabric (1)\contracts\broadcast\DeployBaseSepolia.s.sol\84532\run-latest.json`
- **VeklomSafetyRegistry:** `0x303b164470010c49400139c2afa50bfc5a14c43a` (`LIVE_BYTECODE=true`, `4,894` hex chars)
- **VeklomEthicalSlashingDispatcher:** `0x401f0545f6d897952e215c86302b9f34d935a75e` (`LIVE_BYTECODE=true`, `8,058` hex chars)
- **VeklomAuthorityGate:** `0x42812a850685bc1ddcf1b8f552dd37b27aaf7a5b` (`LIVE_BYTECODE=true`, `15,058` hex chars)
- **OperatorStakingFactory:** `0xae7a99bf4268aac693cc6305c73fb6f87e155a59` (`LIVE_BYTECODE=true`, `2,058` hex chars)
