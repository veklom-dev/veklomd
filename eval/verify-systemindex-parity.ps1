$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Exe = Join-Path $Root "target\debug\veklomd.exe"
if (-not (Test-Path $Exe)) { throw "Missing binary: $Exe" }

$TargetName = "SKILL.md"

$swSys = [System.Diagnostics.Stopwatch]::StartNew()
$conn = New-Object -ComObject ADODB.Connection
$conn.Open("Provider=Search.CollatorDSO;Extended Properties='Application=Windows';")
$rs = New-Object -ComObject ADODB.Recordset
$rs.Open("SELECT TOP 5 System.ItemName, System.ItemPathDisplay FROM SystemIndex WHERE System.ItemName = '$TargetName'", $conn)
$sysPath = $null
while (-not $rs.EOF) {
    $candidate = [string]$rs.Fields.Item("System.ItemPathDisplay").Value
    if (($candidate -notmatch '\\node_modules\\') -and (Test-Path -LiteralPath $candidate)) {
        $sysPath = $candidate
        break
    }
    $rs.MoveNext()
}
$rs.Close()
$conn.Close()
$swSys.Stop()

if ([string]::IsNullOrWhiteSpace($sysPath)) {
    throw "SystemIndex returned no hit for $TargetName"
}

$ParentDir = Split-Path -Parent $sysPath
$TmpDir = Join-Path $env:TEMP "veklom_sysindex_parity_$PID"
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null
$TmpDb = Join-Path $TmpDir "parity.db"
$TmpCbor = Join-Path $TmpDir "parity.cborlog"

try {
    $swVek = [System.Diagnostics.Stopwatch]::StartNew()
    & $Exe --db $TmpDb --cborlog $TmpCbor --json scan --root $ParentDir | Out-Null
    $qJson = & $Exe --db $TmpDb --cborlog $TmpCbor --json query "SKILL" --limit 25 | Out-String
    $swVek.Stop()

    $hits = $qJson | ConvertFrom-Json
    if ($hits -isnot [System.Array]) { $hits = @($hits) }
    $match = $hits | Where-Object { $_.path -eq $sysPath } | Select-Object -First 1
    if ($null -eq $match) {
        throw "VEKLOMD did not match canonical SystemIndex path: $sysPath"
    }

    $result = [ordered]@{
        schema = "veklom.windows_native_search_parity.v1"
        milestone = "WINDOWS_NATIVE_SEARCH_PARITY_PASS"
        target_file = $TargetName
        system_index_path = $sysPath
        veklomd_path = $match.path
        canonical_path_parity = ($sysPath -eq $match.path)
        veklomd_blake3 = $match.blake3_hash
        system_index_latency_ms = $swSys.ElapsedMilliseconds
        veklomd_scan_query_latency_ms = $swVek.ElapsedMilliseconds
        all_passed = $true
    }
    $result | ConvertTo-Json -Depth 4
} finally {
    Remove-Item -Recurse -Force -Path $TmpDir -ErrorAction SilentlyContinue
}
