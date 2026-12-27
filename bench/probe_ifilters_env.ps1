# Read-Only Windows Search IFilter, Extension Mode, and Search DB Manifest Probe
$ErrorActionPreference = 'SilentlyContinue'

$outPath = "C:\Users\veklom\.gemini\antigravity\scratch\veklomd\bench\results\probook_g8_ifilter_environment.json"

# 1. OS & Power State
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$bat = Get-CimInstance Win32_Battery | Select-Object -First 1
$acPower = if ($bat) { ($bat.BatteryStatus -eq 2) } else { $true }

# 2. Windows Search DB Size on Disk
$searchDataDir = "C:\ProgramData\Microsoft\Search\Data\Applications\Windows"
$dbFiles = @()
if (Test-Path $searchDataDir) {
    $dbFiles = Get-ChildItem -Path $searchDataDir -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match 'Windows\.(db|edb)' -or $_.Name -match 'Windows-gather\.db' -or $_.Name -match 'Windows-usn\.db' } |
        ForEach-Object {
            [PSCustomObject]@{
                name    = $_.Name
                size_mb = [math]::Round($_.Length / 1MB, 2)
                mtime   = $_.LastWriteTimeUtc.ToString("o")
            }
        }
}

# 3. Registered IFilter & Properties-vs-Contents per Extension
$extensions = @(".txt",".md",".mdc",".json",".yaml",".yml",".dsl",".pdf",".docx",".xlsx",".pptx",".html",".csv",".rs",".ts",".py",".ps1",".sql",".toml")
$extTable = @()

foreach ($ext in $extensions) {
    $phClsid = (Get-ItemProperty "HKLM:\SOFTWARE\Classes\$ext\PersistentHandler").'(default)'
    $filterClsid = $null
    $filterDll = $null
    $filterDesc = $null

    if ($phClsid) {
        $filterClsid = (Get-ItemProperty "HKLM:\SOFTWARE\Classes\CLSID\$phClsid\PersistentAddinsRegistered\{89BCB740-6119-101A-BCB7-00DD010655AF}").'(default)'
    }
    if ($filterClsid) {
        $filterDesc = (Get-ItemProperty "HKLM:\SOFTWARE\Classes\CLSID\$filterClsid").'(default)'
        $filterDll = (Get-ItemProperty "HKLM:\SOFTWARE\Classes\CLSID\$filterClsid\InprocServer32").'(default)'
    }

    # Check Windows Search per-extension policy override
    $wsOverride = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows Search\Gather\Windows\SystemIndex\Extensions\ExtensionList" -Name $ext -ErrorAction SilentlyContinue
    $wsExtKey = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows Search\FileChangeClientConfigs\$ext" -ErrorAction SilentlyContinue
    $perceived = (Get-ItemProperty "HKLM:\SOFTWARE\Classes\$ext").PerceivedType

    $mode = if ($filterClsid -and $filterDll) {
        "Properties + Contents (IFilter)"
    } elseif ($phClsid) {
        "PersistentHandler (no IFilter DLL)"
    } else {
        "Properties Only (No IFilter)"
    }

    $extTable += [PSCustomObject]@{
        extension        = $ext
        perceived_type   = $perceived
        indexing_mode    = $mode
        persistent_clsid = $phClsid
        ifilter_clsid    = $filterClsid
        ifilter_name     = $filterDesc
        ifilter_dll      = $filterDll
    }
}

Write-Host "=== WINDOWS SEARCH & IFILTER SUBSTRATE MANIFEST ===" -ForegroundColor Cyan
Write-Host ("OS: {0} | Build: {1} | Model: {2} | AC Power: {3}" -f $os.Caption, $os.BuildNumber, $cs.Model, $acPower) -ForegroundColor Yellow

Write-Host "`nSearch Database Files ($searchDataDir):" -ForegroundColor Yellow
if ($dbFiles.Count -gt 0) {
    $dbFiles | Format-Table -AutoSize
} else {
    Write-Host "  (Requires elevated read on ProgramData\Microsoft\Search\Data or path not readable unprivileged)" -ForegroundColor DarkGray
}

Write-Host "Registered Extension IFilters (Properties Only vs Properties + Contents):" -ForegroundColor Yellow
$extTable | Select-Object extension, indexing_mode, ifilter_name, ifilter_dll | Format-Table -AutoSize

$manifest = [PSCustomObject]@{
    timestamp_utc = (Get-Date).ToUniversalTime().ToString("o")
    os_caption    = $os.Caption
    os_version    = $os.Version
    os_build      = $os.BuildNumber
    machine_model = $cs.Model
    ac_power      = $acPower
    search_db_files = $dbFiles
    extensions    = $extTable
}

$manifest | ConvertTo-Json -Depth 5 | Set-Content -Path $outPath -Encoding UTF8
Write-Host "Saved manifest to $outPath" -ForegroundColor Cyan
