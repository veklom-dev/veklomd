# VEKLOM (`veklomd`) — Live Windows 11 Verification Report

**Date:** `2026-12-21` · **Host:** HP ProBook 440 G8 (`i5-1135G7`, `15.73 GB` usable RAM, Windows 11)  
**Verified Debug Binary:** `target\debug\veklomd.exe` (`45,855,854 bytes`, ran cleanly past Smart App Control)  
**Binary SHA-256:** `F1AD2ED2A93CE46E20EA670A343D37830E08516926F56C06DE2FFCE82A2D7475`  
**Persistent Dogfood DB:** `dogfood\veklom.db` + `dogfood\veklom.cborlog`

---

## 1. Summary Matrix (Verified Live vs. Unresolved Limitations)

| Check | Result | Concrete Evidence |
| :--- | :--- | :--- |
| **Real Windows AI/dev folder scan** | **PASS** | `199` governed assets, `220` graph edges across `.gemini\config` (`129`), `skiesbyveklom` (`12`), `Downloads` (`58`). |
| **`.cborlog` CRC-32C integrity** | **PASS** | `199 / 199` frames valid (`68,655 bytes`, `valid: true`). |
| **Invariant 5 lineage chain** | **PASS** | `lineage_valid: true`, latest state root `8c8bc327956e277b9165ca81af6855444881d4299d935cac7591f8a9a3c34d09`. |
| **Live disk re-hash (`verify --check-disk`)** | **PASS (4-State Classified)** | `verified_unchanged: 198`, `modified_concurrent: ["C:\\Users\\veklom\\skiesbyveklom\\suite\\raftslab\\data\\raftslab.db"]` (verified via `live_mtime > recorded_mtime`), `inaccessible: []`, `integrity_failures: []`. |
| **RFC 6962 / SCITT Merkle proof (`merkle-proof`)** | **PASS (Fixed & Verified Live)** | Fixed SQL column bug in `src/db.rs` (`seq, asset_id, state_root, receipt_jcs`). Live proof: `199` leaves, inclusion `leaf #198` (`path_len=4`, `verified=true`), consistency `99 -> 199` (`hashes=9`, `verified=true`), Merkle root `88b600fdae939b4b2153167dae7341a7024412e0a4340811caec72fc2a79ceae`. |
| **BLAKE3 Deduplication (`dedupe`)** | **PASS** | Found `16` real duplicate groups (`233,090 bytes` reclaimable) across `.gemini`, `skiesbyveklom`, and `Downloads`. |
| **Unprivileged NTFS USN delta (`live_usn_delta_detects_new_skill`)** | **PASS** | `records=7`, `unique_resolved=2`, `detected_new_skill=true` (`0.61s`, zero UAC, zero directory walk). |
| **ActiveCore RAM Gate (Live 97% Load)** | **PASS** | Detected `0.32 GB / 15.73 GB free (97% load)` and degraded cleanly to `Fts5Only` without freezing the host. |
| **TPM 2.0 CNG Provider** | **PASS** | `TPM 2.0 CNG Key Storage Provider opened successfully (hardware-backed keys ready)`. |
| **Windows Search `SystemIndex` (`Search.CollatorDSO`)** | **PASS (Live Retrieval Proven)** | Retrieved `5` real `.txt` files directly from `SystemIndex` (`SCOPE='file:C:/Users/veklom/Documents' AND System.FileExtension = '.txt'`), including `file:C:/Users/veklom/Documents/samia.txt` (`18,081 ms`) and `llms.txt` (`18,143 ms`). Also proved real-world lag: `veklom_parity_check_1221.txt` (created earlier inside `Documents\VEKLOM-PARITY-TEST`) was still absent from `SystemIndex`, demonstrating why `veklomd`'s `0.61s` unprivileged NTFS USN complements `WSearch`. |
| **Signed Release Binary (`target\release\veklomd.exe`)** | **OPEN (External Signing)** | Windows 11 Smart App Control blocks unsigned freshly built release `.exe` (`os error 4551`). Requires Microsoft Artifact Signing or Microsoft Store MSIX signing. |

---

## 2. Exact Unsandboxed Command to Verify Windows Search `SystemIndex`

Run this in a normal Windows PowerShell window on the ProBook:

```powershell
$conn = New-Object -ComObject ADODB.Connection
$conn.Open("Provider=Search.CollatorDSO;Extended Properties='Application=Windows';")
$rs = New-Object -ComObject ADODB.Recordset
$rs.Open("SELECT TOP 5 System.ItemName, System.ItemPathDisplay FROM SystemIndex WHERE System.ItemName LIKE '%.md' OR System.ItemName LIKE '%.txt'", $conn)
while (-not $rs.EOF) { Write-Output ($rs.Fields.Item("System.ItemName").Value + " | " + $rs.Fields.Item("System.ItemPathDisplay").Value); $rs.MoveNext() }
$rs.Close(); $conn.Close()
```

## Elevated Thermal Baseline (HP ProBook 440 G8 — `MSAcpi_ThermalZoneTemperature`)

Captured live from an elevated Windows PowerShell 5.1 session on `2026-12-26`:

| ACPI Thermal Zone | Temperature (°C) | Notes |
| :--- | :--- | :--- |
| `ACPI\ThermalZone\CPUZ_0` | **58.05 °C** | Primary CPU package zone |
| `ACPI\ThermalZone\LOCZ_0` | **51.05 °C** | Local chassis / board zone |
| `ACPI\ThermalZone\EXTZ_0` | **47.05 °C** | External / exhaust zone |
| `ACPI\ThermalZone\SK1Z_0` | **39.05 °C** | Skin sensor 1 |
| `ACPI\ThermalZone\CHGZ_0` | **36.05 °C** | Battery charger IC zone |
| `ACPI\ThermalZone\GFXZ_0` | **25.05 °C** | iGPU zone |
| `ACPI\ThermalZone\BATZ_0` | **22.05 °C** | Battery pack zone |
| `ACPI\ThermalZone\SK2Z_0` | `0.05 °C` | Stubbed / unpopulated ACPI zone |
| `ACPI\ThermalZone\PCHZ_0` | `0.05 °C` | Stubbed / unpopulated ACPI zone |

**Status:** Gate 1 (live `°C` thermal sensor baseline on i5-1135G7) is **COMPLETE & RECORDED**.  
**Remaining External Gates (2):**
1. **Smart App Control (`os error 4551`):** Activate Microsoft Artifact Signing or Store `MSIX` signing for `target\release\veklomd.exe`.
2. **Second clean Windows 11 host:** Run `.\eval\reproduce-clean-win11.ps1` on a second machine.

### 60-Second Sustained Poll (`eval/thermal-60s.csv`)

- **Samples:** `60` (`06:58:47` → `07:00:59`, ~2 min wall time due to CIM poll interval)
- **CPU Load Range:** `31%` min → `100%` max (sustained `90–100%` bursts)
- **`ACPI\ThermalZone\CPUZ_0`:** `Min = 58.05 °C`, `Avg = 58.05 °C`, `Max = 58.05 °C` (0.00 °C variance)
- **Honest Engineering Note:** Because `CPUZ_0` did not move by even `0.1 °C` across sustained `31%–100%` CPU load swings, HP's `MSAcpi_ThermalZoneTemperature` WMI interface on BIOS `T70 Ver. 01.25.01` appears **firmware-cached / latched** rather than a live MSR die-temperature sensor. True dynamic die-temperature telemetry on this ProBook requires direct Intel MSR/PECI reading (e.g., HWiNFO64 / LibreHardwareMonitor / Intel Power Gadget).

### Multi-Zone & Clock Verification (`eval/thermal-zones-clock.csv`)

- **Samples:** `15` (`07:02:50` → `07:03:35`), **CPU Load:** `43%` → `97%`
- **`CPUZ_0`:** `58.05 °C` (flat) · **`LOCZ_0`:** `51.05 °C` (flat) · **`EXTZ_0`:** `47.05 °C` (flat) · **`SK1Z_0`:** `39.05 °C` (flat)
- **`Win32_Processor.CurrentClockSpeed`:** `2419 MHz` (flat nominal base clock)
- **Definitive Conclusion:** On HP ProBook 440 G8 (`BIOS T70 Ver. 01.25.01`), **both** `MSAcpi_ThermalZoneTemperature` and `Win32_Processor.CurrentClockSpeed` return static/latched firmware values under load. Dynamic turbo clock requires `\Processor Information(_Total)\% Processor Performance`, and live die temperature requires direct Intel MSR/PECI reading (HWiNFO64 / LibreHardwareMonitor).

### Live Dynamic Turbo Scaling (`\Processor Information(_Total)\% Processor Performance`)

Captured live on `2026-12-26` (`07:16:42` → `07:16:56`, 15 samples, bypassing the latched WMI/ACPI `2419 MHz` stub):

- **`PerfPct` Range:** `88.6%` min → **`110.5%` max** (live turbo above base clock)
- **`EstMHz` Range:** **`2,142 MHz` min → `2,673 MHz` max** (nominal base `2,419 MHz`)
- **`UtilPct` Range:** `48.2%` min → `82.3%` max
- **Verdict:** Dynamic frequency scaling is active and verified live on this HP ProBook 440 G8; the earlier flat `2419 MHz` reading was strictly a WMI `Win32_Processor.CurrentClockSpeed` limitation.
