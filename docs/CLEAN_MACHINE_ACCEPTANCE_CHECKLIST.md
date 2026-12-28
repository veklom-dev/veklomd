# VEKLOM (`veklomd`) — Clean-Machine Acceptance Checklist

This checklist defines the reproducible acceptance gates required to qualify a release build on a **second, clean Windows 11 machine** (outside the author's primary development workstation).

## 1. Pre-Flight Trust & Binary Integrity
- [ ] Verify SHA-256 of the downloaded archive against `dist/SHA256SUMS.txt` (`Get-FileHash -Algorithm SHA256`).
- [ ] Confirm Smart App Control (`VerifiedAndReputablePolicyState`) and Authenticode signature (`Get-AuthenticodeSignature .\bin\veklomd.exe` -> `Valid`, signed via Microsoft Artifact Signing / `Azure.CodeSigning.Dlib.dll`).
- [ ] Confirm **zero** kernel drivers installed and **zero** UAC elevation prompts required.

## 2. Native Windows Substrate & Parity Checks
- [ ] **Asset Intelligence & Hardware**: `veklomd --json latent-apis` reports logical processors, RAM load, `tbs_submit_command_ok: true`, `wbcl_tcg_log_ok: true`, `ncrypt_create_claim_export: true`, `ncrypt_verify_claim_export: true`.
- [ ] **Windows Search `SystemIndex` Parity**: Run `.\eval\verify-systemindex-parity.ps1` and verify Windows Search `SystemIndex` and `veklomd` resolve the exact same canonical path.
- [ ] **Live Win32 Authz**: `veklomd --json authority --path <file>` returns `authz_evaluated: true` and `granted_access_hex`.

## 3. End-to-End Cryptographic & Governance Assurance
- [ ] **End-to-End Chain**: `node .\eval\verify-e2e-telemetry-crypto-chain.mjs` passes all 6 stages (NTFS asset + `:Zone.Identifier` MOTW -> `.cborlog` -> RFC 6962 Merkle proof -> TPM 2.0 checkpoint -> `verify --check-disk` -> 1-byte asset & `.cborlog` tamper falsification).
- [ ] **Zero-Config OpenAI Sanctuary**: `node .\eval\verify-openai-sanctuary.mjs` verifies `/health`, `/v1/models`, `/v1/chat/completions`, and 403/429 rejections for MOTW `ZoneId=3`, memory cap, disallowed API, and SLA timeout.

## 4. Clean Removal
- [ ] If installed, inspect the task action to confirm it points to this installation, then run `Unregister-ScheduledTask -TaskName VEKLOM-Sovereign-Observer -Confirm` and remove the extracted directory; confirm zero residual services, drivers, or registry keys remain.
