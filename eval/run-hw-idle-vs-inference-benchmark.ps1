$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Exe = Join-Path $Root "target\debug\veklomd.exe"
$OutCsv = Join-Path $PSScriptRoot "hw_baseline_idle_vs_inference.csv"
$OutJson = Join-Path $PSScriptRoot "hw_baseline_idle_vs_inference_summary.json"

$TempDir = Join-Path $env:TEMP ("veklom_hwbench_" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Force -Path $TempDir | Out-Null
$DbPath = Join-Path $TempDir "bench.db"
$CborPath = Join-Path $TempDir "bench.cborlog"
$SessionFile = Join-Path $TempDir "veklomd.session.json"
$Port = 47955

$Srv = Start-Process -FilePath $Exe -ArgumentList @("--db", $DbPath, "--cborlog", $CborPath, "serve", "--addr", "127.0.0.1:$Port", "--no-shm") -PassThru -WindowStyle Hidden

function Sample-Metrics([string]$Phase, [int]$Idx) {
    $ts = (Get-Date).ToUniversalTime().ToString("o")
    $cpuPct = 0.0
    $perfPct = 0.0
    $freqMhz = 0.0
    $availMb = 0.0
    $gpuUtilPct = 0.0

    try {
        $c = Get-Counter -Counter @(
            '\Processor Information(_Total)\% Processor Time',
            '\Processor Information(_Total)\% Processor Performance',
            '\Processor Information(_Total)\Processor Frequency',
            '\Memory\Available MBytes'
        ) -ErrorAction Stop
        $cpuPct = [Math]::Round($c.CounterSamples[0].CookedValue, 2)
        $perfPct = [Math]::Round($c.CounterSamples[1].CookedValue, 2)
        $freqMhz = [Math]::Round($c.CounterSamples[2].CookedValue, 1)
        $availMb = [Math]::Round($c.CounterSamples[3].CookedValue, 1)
    } catch {}

    try {
        $gpuSamples = (Get-Counter '\GPU Engine(*engtype_3D)\Utilization Percentage' -ErrorAction Stop).CounterSamples
        $gpuUtilPct = [Math]::Round((($gpuSamples | Measure-Object -Property CookedValue -Sum).Sum), 2)
    } catch {}

    $effMhz = [Math]::Round(($freqMhz * $perfPct) / 100.0, 1)
    return [pscustomobject]@{
        timestamp_utc      = $ts
        phase              = $Phase
        sample_index       = $Idx
        cpu_util_pct       = $cpuPct
        cpu_perf_pct       = $perfPct
        cpu_base_freq_mhz  = $freqMhz
        cpu_eff_clock_mhz  = $effMhz
        gpu_3d_util_pct    = $gpuUtilPct
        mem_available_mb   = $availMb
    }
}

$Rows = New-Object System.Collections.Generic.List[object]
$OllamaPsText = ""
$InferenceLatencyMs = 0
$ExecutionBackend = ""
$ReceiptId = ""
$WorkloadVerified = $false

try {
    # Wait for session file
    $CapToken = ""
    for ($i = 0; $i -lt 50; $i++) {
        if (Test-Path $SessionFile) {
            $sess = Get-Content $SessionFile -Raw | ConvertFrom-Json
            if ($sess.cap_token) { $CapToken = $sess.cap_token; break }
        }
        Start-Sleep -Milliseconds 150
    }
    if (-not $CapToken) { throw "Failed to acquire veklomd cap_token" }

    # Phase 1: Idle baseline (6 samples)
    for ($i = 1; $i -le 6; $i++) {
        $Rows.Add((Sample-Metrics "idle" $i))
        Start-Sleep -Milliseconds 400
    }

    # Phase 2: Controlled governed inference workload via veklomd -> Ollama (llama3.2:latest)
    $Headers = @{
        "Authorization" = "Bearer $CapToken"
        "Content-Type"  = "application/json"
    }
    $Body = @{
        model    = "llama3.2:latest"
        messages = @(
            @{ role = "user"; content = "Write a concise 4-sentence technical explanation of why dual-channel DDR4 memory improves integrated GPU bandwidth on laptops." }
        )
        file_path = (Join-Path $Root "Cargo.toml")
    } | ConvertTo-Json -Depth 4

    $Sw = [System.Diagnostics.Stopwatch]::StartNew()
    $Job = Start-Job -ScriptBlock {
        param($url, $hdrs, $jsonBody)
        Invoke-RestMethod -Uri $url -Method Post -Headers $hdrs -Body $jsonBody -TimeoutSec 60
    } -ArgumentList "http://127.0.0.1:$Port/v1/chat/completions", $Headers, $Body

    $wIdx = 0
    while ($Job.State -eq "Running") {
        $wIdx++
        $Rows.Add((Sample-Metrics "workload_inference" $wIdx))
        Start-Sleep -Milliseconds 300
    }
    $Sw.Stop()
    $InferenceLatencyMs = [Math]::Round($Sw.Elapsed.TotalMilliseconds, 1)

    $Resp = Receive-Job -Job $Job
    Remove-Job -Job $Job -Force
    $ExecutionBackend = $Resp.execution_backend
    $ReceiptId = $Resp.veklom_receipt.receipt_id
    $WorkloadVerified = [bool]$Resp.assurance_levels.workload_execution_verified

    try { $OllamaPsText = (& ollama ps 2>&1 | Out-String).Trim() } catch { $OllamaPsText = "ollama ps unavailable" }

    # Phase 3: Cooldown (4 samples)
    for ($i = 1; $i -le 4; $i++) {
        $Rows.Add((Sample-Metrics "cooldown" $i))
        Start-Sleep -Milliseconds 400
    }

    $Rows | Export-Csv -Path $OutCsv -NoTypeInformation -Encoding UTF8

    function Summarize([string]$PhaseName) {
        $sub = @($Rows | Where-Object { $_.phase -eq $PhaseName })
        if ($sub.Count -eq 0) { return $null }
        return [ordered]@{
            samples              = $sub.Count
            avg_cpu_util_pct     = [Math]::Round(($sub | Measure-Object cpu_util_pct -Average).Average, 2)
            max_cpu_util_pct     = [Math]::Round(($sub | Measure-Object cpu_util_pct -Maximum).Maximum, 2)
            avg_eff_clock_mhz    = [Math]::Round(($sub | Measure-Object cpu_eff_clock_mhz -Average).Average, 1)
            max_eff_clock_mhz    = [Math]::Round(($sub | Measure-Object cpu_eff_clock_mhz -Maximum).Maximum, 1)
            avg_gpu_3d_util_pct  = [Math]::Round(($sub | Measure-Object gpu_3d_util_pct -Average).Average, 2)
            max_gpu_3d_util_pct  = [Math]::Round(($sub | Measure-Object gpu_3d_util_pct -Maximum).Maximum, 2)
            min_mem_available_mb = [Math]::Round(($sub | Measure-Object mem_available_mb -Minimum).Minimum, 1)
        }
    }

    $Summary = [ordered]@{
        schema                        = "veklom.hw_idle_vs_inference_benchmark.v1"
        host                          = "HP ProBook 440 G8 (i5-1135G7, BIOS T70 Ver. 01.25.01, Win11 Build 26300.10253)"
        memory_smbios_finding         = "Mixed DIMMs: Slot1 Samsung DDR4-3200 (8GB) + Slot2 Micron DDR4-2667 (8GB) => ConfiguredClockSpeed=2667 MT/s dual-channel"
        tdp_note                      = "HWiNFO64 displays 28W TDP (not live package power watts; ring-0 watts/Tjunc require HWiNFO64 Sensors CSV)"
        execution_backend             = $ExecutionBackend
        workload_execution_verified   = $WorkloadVerified
        receipt_id                    = $ReceiptId
        inference_wall_ms             = $InferenceLatencyMs
        ollama_ps_processor_split     = $OllamaPsText
        csv_path                      = $OutCsv
        phases                        = [ordered]@{
            idle               = Summarize "idle"
            workload_inference = Summarize "workload_inference"
            cooldown           = Summarize "cooldown"
        }
    }
    $SummaryJson = $Summary | ConvertTo-Json -Depth 5
    $SummaryJson | Set-Content -Path $OutJson -Encoding UTF8
    Write-Output $SummaryJson
} finally {
    if ($Srv -and -not $Srv.HasExited) { Stop-Process -Id $Srv.Id -Force -ErrorAction SilentlyContinue }
    Remove-Item -Recurse -Force $TempDir -ErrorAction SilentlyContinue
}
