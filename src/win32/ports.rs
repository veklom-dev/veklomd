use serde::{Deserialize, Serialize};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListeningPort {
    pub port: u16,
    pub address: String,
    pub pid: u32,
    pub process: String,
    pub executable: String,
    pub exposure: String,
}

/// Collects live TCP listening ports and owning processes via Windows PowerShell CIM/NetTCPConnection.
/// Returns real OS state (never fabricated).
pub fn snapshot_listening_ports() -> Result<Vec<ListeningPort>, String> {
    let ps_cmd = r#"
$procs = @{}
Get-CimInstance Win32_Process | ForEach-Object { $procs[$_.ProcessId] = $_ }
$rows = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Sort-Object LocalPort | ForEach-Object {
    $p = $procs[$_.OwningProcess]
    $addr = [string]$_.LocalAddress
    $exp = if ($addr -eq '127.0.0.1' -or $addr -eq '::1') { 'loopback' } else { 'network_exposed' }
    [PSCustomObject]@{
        port = [int]$_.LocalPort
        address = $addr
        pid = [int]$_.OwningProcess
        process = if ($p -and $p.Name) { [string]$p.Name } else { 'unknown' }
        executable = if ($p -and $p.ExecutablePath) { [string]$p.ExecutablePath } else { '' }
        exposure = $exp
    }
})
$rows | ConvertTo-Json -Compress
"#;

    let output = Command::new("powershell")
        .args(["-NoProfile", "-Command", ps_cmd])
        .output()
        .map_err(|e| format!("Failed to invoke PowerShell for TCP snapshot: {}", e))?;

    if !output.status.success() {
        return Err(format!(
            "TCP snapshot failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if stdout.is_empty() || stdout == "null" {
        return Ok(Vec::new());
    }

    // PowerShell ConvertTo-Json emits a single object if there's 1 item, or an array for >1.
    if stdout.starts_with('[') {
        serde_json::from_str(&stdout).map_err(|e| format!("Failed to parse TCP JSON: {}", e))
    } else {
        let single: ListeningPort =
            serde_json::from_str(&stdout).map_err(|e| format!("Failed to parse single TCP JSON: {}", e))?;
        Ok(vec![single])
    }
}
