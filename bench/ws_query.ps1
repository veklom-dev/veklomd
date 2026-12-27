<#
.SYNOPSIS
  Lane 1 (Windows Search / SystemIndex via Search.CollatorDSO) runner + Machine Manifest collector
  for Windows Native Substrate Benchmark v1.
#>
param(
    [Parameter(Mandatory=$true)][string]$Mode,
    [string]$QuerySuitePath = "",
    [string]$OutPath = "",
    [string]$RunId = "run-0",
    [string]$CorpusVersion = "corpus-v1",
    [string]$EnvHash = "",
    [string]$BinaryHash = ""
)

$ErrorActionPreference = "SilentlyContinue"

if ($Mode -eq "env") {
    $os  = Get-CimInstance Win32_OperatingSystem
    $cs  = Get-CimInstance Win32_ComputerSystem
    $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
    $disk = Get-PhysicalDisk | Select-Object -First 1
    $drv = Get-PSDrive C
    $wsearch = Get-Service -Name WSearch
    $batt = Get-CimInstance Win32_Battery | Select-Object -First 1
    $powerSource = if ($batt -and $batt.BatteryStatus -eq 1) { "Battery" } else { "AC" }

    # Query Search.db size if readable
    $searchDbPath = "C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.db"
    $searchDbBytes = if (Test-Path $searchDbPath) { (Get-Item $searchDbPath).Length } else { $null }

    $manifest = [ordered]@{
        captured_utc          = (Get-Date).ToUniversalTime().ToString("o")
        test_state            = "State B: VEKLOM development load"
        windows_caption       = $os.Caption
        windows_version       = $os.Version
        windows_build         = $os.BuildNumber
        machine_manufacturer  = $cs.Manufacturer
        machine_model         = $cs.Model
        cpu_name              = $cpu.Name
        logical_processors    = $cpu.NumberOfLogicalProcessors
        total_ram_gb          = [math]::Round($cs.TotalPhysicalMemory / 1GB, 2)
        ssd_model             = $disk.FriendlyName
        ssd_media_type        = [string]$disk.MediaType
        c_free_gb             = [math]::Round($drv.Free / 1GB, 2)
        c_free_pct            = [math]::Round(($drv.Free / ($drv.Used + $drv.Free)) * 100, 1)
        wsearch_status        = [string]$wsearch.Status
        wsearch_start_type    = [string]$wsearch.StartType
        wsearch_db_bytes      = $searchDbBytes
        power_source          = $powerSource
        veklom_binary_sha256  = $BinaryHash
    }
    $manifest | ConvertTo-Json -Depth 5 | Set-Content -Path $OutPath -Encoding UTF8
    exit 0
}

if ($Mode -eq "query") {
    $queries = Get-Content $QuerySuitePath -Raw | ConvertFrom-Json
    $freq = [System.Diagnostics.Stopwatch]::Frequency
    $lines = New-Object System.Collections.Generic.List[string]

    $conn = New-Object -ComObject ADODB.Connection
    $conn.Open('Provider=Search.CollatorDSO;Extended Properties="Application=Windows";')

    foreach ($q in $queries) {
        $t0 = [System.Diagnostics.Stopwatch]::GetTimestamp()
        $errCode = $null
        $hits = New-Object System.Collections.Generic.List[object]

        try {
            $sql = [string]$q.ws_sql
            $rs = $conn.Execute($sql)
            $rank = 0
            while (-not $rs.EOF -and $rank -lt 25) {
                $rank++
                $url = [string]$rs.Fields.Item("System.ItemPathDisplay").Value
                $fname = [string]$rs.Fields.Item("System.FileName").Value
                $hits.Add([PSCustomObject]@{
                    rank = $rank
                    path = $url
                    name = $fname
                })
                $rs.MoveNext()
            }
            $rs.Close()
        } catch {
            $errCode = $_.Exception.Message
        }

        $t1 = [System.Diagnostics.Stopwatch]::GetTimestamp()
        $latMs = [math]::Round((($t1 - $t0) * 1000.0) / $freq, 3)

        $rec = [ordered]@{
            run_id               = $RunId
            corpus_version       = $CorpusVersion
            query_id             = $q.query_id
            category             = $q.category
            lane                 = "windows_search"
            started_monotonic_ns = [int64](($t0 * 1000000000.0) / $freq)
            finished_monotonic_ns= [int64](($t1 * 1000000000.0) / $freq)
            latency_ms           = $latMs
            result_count         = $hits.Count
            results              = $hits
            error_code           = $errCode
            environment_hash     = $EnvHash
            binary_hash          = $BinaryHash
        }
        $lines.Add(($rec | ConvertTo-Json -Depth 6 -Compress))
    }

    $conn.Close()
    $lines | Set-Content -Path $OutPath -Encoding UTF8
    exit 0
}
