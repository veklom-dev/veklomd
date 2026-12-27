# VEKLOM Campaign 1.5 — Windows Search Canary & ISearchQueryHelper Diagnostic
# Separates Coverage from Freshness and resolves the unexplained 0% SystemIndex result.
$ErrorActionPreference = 'Continue'

$outDir = "C:\Users\veklom\.gemini\antigravity\scratch\veklomd\bench\results"
if (-not (Test-Path $outDir)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }
$outJson = Join-Path $outDir "campaign1_5_windows_canary.json"

Write-Host "=== CAMPAIGN 1.5: WINDOWS SEARCH CANARY & LAYER A-E DIAGNOSTIC ===" -ForegroundColor Cyan

# 1. Service & Catalog Status via WSearch + Registry
$svc = Get-Service WSearch -ErrorAction SilentlyContinue
Write-Host "`n[1] WSearch Service: Status=$($svc.Status), StartType=$($svc.StartType)" -ForegroundColor Yellow

# Check Search Indexing Policy / Scope Rules from Registry
$scopeRules = @()
$rulePaths = @(
    "HKLM:\SOFTWARE\Microsoft\Windows Search\CrawlScopeManager\Windows\SystemIndex\WorkingSetRules",
    "HKLM:\SOFTWARE\Microsoft\Windows Search\CrawlScopeManager\Windows\SystemIndex\DefaultRules"
)
foreach ($rp in $rulePaths) {
    if (Test-Path $rp) {
        Get-ChildItem $rp -ErrorAction SilentlyContinue | ForEach-Object {
            $props = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
            if ($props.URL) {
                $scopeRules += [PSCustomObject]@{
                    Source  = Split-Path $rp -Leaf
                    URL     = $props.URL
                    Include = $props.Include
                    Default = $props.Default
                }
            }
        }
    }
}
Write-Host "[2] CrawlScopeManager WorkingSet/Default Rules ($($scopeRules.Count) total):" -ForegroundColor Yellow
$scopeRules | Where-Object { $_.Source -eq 'WorkingSetRules' } | Select-Object -First 25 | ForEach-Object {
    $flag = if ($_.Include -eq 1) { "INCLUDE" } else { "EXCLUDE" }
    Write-Host "    [$flag] $($_.URL)"
}

# Check .txt persistent handler / content filter status
$txtPerceived = (Get-ItemProperty "HKCR:\.txt" -ErrorAction SilentlyContinue)
$txtFilter = (Get-ItemProperty "HKLM:\SOFTWARE\Classes\.txt\PersistentHandler" -ErrorAction SilentlyContinue).'(default)'
Write-Host "[3] .txt PersistentHandler CLSID: $txtFilter" -ForegroundColor Yellow

# Helper: Execute OLE DB query against Search.CollatorDSO
function Invoke-WinSearchSql {
    param([string]$Sql, [string]$ConnStr = 'Provider=Search.CollatorDSO;Extended Properties="Application=Windows";')
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $rows = @()
    $err = $null
    try {
        $conn = New-Object -ComObject ADODB.Connection
        $conn.Open($ConnStr)
        $rs = $conn.Execute($Sql)
        while (-not $rs.EOF) {
            $obj = @{}
            for ($i = 0; $i -lt $rs.Fields.Count; $i++) {
                $f = $rs.Fields.Item($i)
                $obj[$f.Name] = $f.Value
            }
            $rows += [PSCustomObject]$obj
            $rs.MoveNext()
            if ($rows.Count -ge 25) { break }
        }
        $rs.Close()
        $conn.Close()
    } catch {
        $err = $_.Exception.Message
    }
    $sw.Stop()
    return [PSCustomObject]@{
        Sql        = $Sql
        Count      = $rows.Count
        LatencyMs  = [math]::Round($sw.Elapsed.TotalMilliseconds, 2)
        Error      = $err
        SampleRows = $rows
    }
}

# 2. Baseline Sanity Check: Can SystemIndex see ANY existing files in C:\Users\veklom\Documents or overall?
Write-Host "`n[4] Baseline SystemIndex Sanity Check (already-indexed files):" -ForegroundColor Yellow
$docsPath = [Environment]::GetFolderPath("MyDocuments")
Write-Host "    Known MyDocuments path: $docsPath"
$docsUrl = "file:" + ($docsPath -replace '\\', '/')
$baseAll = Invoke-WinSearchSql "SELECT TOP 5 System.ItemPathDisplay, System.FileName, System.ItemType FROM SystemIndex"
Write-Host "    Global TOP 5: count=$($baseAll.Count), latency=$($baseAll.LatencyMs)ms, err=$($baseAll.Error)"
$baseAll.SampleRows | ForEach-Object { Write-Host "      - $($_.'System.ItemPathDisplay') [$($_.'System.ItemType')]" }

$baseDocs = Invoke-WinSearchSql "SELECT TOP 5 System.ItemPathDisplay, System.FileName, System.ItemType FROM SystemIndex WHERE SCOPE='$docsUrl'"
Write-Host "    SCOPE='$docsUrl' TOP 5: count=$($baseDocs.Count), latency=$($baseDocs.LatencyMs)ms, err=$($baseDocs.Error)"
$baseDocs.SampleRows | ForEach-Object { Write-Host "      - $($_.'System.ItemPathDisplay') [$($_.'System.ItemType')]" }

$baseBench = Invoke-WinSearchSql "SELECT TOP 5 System.ItemPathDisplay, System.FileName FROM SystemIndex WHERE System.ItemPathDisplay LIKE '%VEKLOM-BENCH%'"
Write-Host "    LIKE '%VEKLOM-BENCH%' TOP 5: count=$($baseBench.Count), latency=$($baseBench.LatencyMs)ms, err=$($baseBench.Error)"
$baseBench.SampleRows | ForEach-Object { Write-Host "      - $($_.'System.ItemPathDisplay')" }

# 3. Layer C: Instantiate official COM ISearchManager -> SystemIndex -> ISearchQueryHelper via C# interop
Write-Host "`n[5] Layer C: Official COM ISearchManager + ISearchQueryHelper Check:" -ForegroundColor Yellow
$csCode = @"
using System;
using System.Runtime.InteropServices;

public static class WinSearchProbe {
    [ComImport, Guid("7D096C5F-AC08-4F1F-BEB7-5C22C517CE39")]
    public class CSearchManager {}

    [ComImport, Guid("AB310581-AC80-11D1-8DF3-00C04FB6EF69"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    public interface ISearchManager {
        void GetIndexerVersionStr([MarshalAs(UnmanagedType.LPWStr)] out string ppszVersionString);
        void GetIndexerVersion(out uint pdwMajor, out uint pdwMinor);
        void GetParameter([MarshalAs(UnmanagedType.LPWStr)] string pszName, out IntPtr ppValue);
        void SetParameter([MarshalAs(UnmanagedType.LPWStr)] string pszName, IntPtr pValue);
        void get_ProxyName([MarshalAs(UnmanagedType.LPWStr)] out string ppszProxyName);
        void get_BypassList([MarshalAs(UnmanagedType.LPWStr)] out string ppszBypassList);
        void SetProxy(int sUseProxy, [MarshalAs(UnmanagedType.Bool)] bool fLocalByPassProxy, uint dwPortNumber, [MarshalAs(UnmanagedType.LPWStr)] string pszProxyName, [MarshalAs(UnmanagedType.LPWStr)] string pszByPassList);
        void GetCatalog([MarshalAs(UnmanagedType.LPWStr)] string pszCatalog, [MarshalAs(UnmanagedType.Interface)] out ISearchCatalogManager ppCatalogManager);
    }

    [ComImport, Guid("AB310581-AC80-11D1-8DF3-00C04FB6EF50"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    public interface ISearchCatalogManager {
        void get_Name([MarshalAs(UnmanagedType.LPWStr)] out string pszName);
        void GetParameter([MarshalAs(UnmanagedType.LPWStr)] string pszName, out IntPtr ppValue);
        void SetParameter([MarshalAs(UnmanagedType.LPWStr)] string pszName, IntPtr pValue);
        void GetCatalogStatus(out int pStatus, out int pPausedReason);
        void Reset();
        void Reindex();
        void ReindexMatchingURLs([MarshalAs(UnmanagedType.LPWStr)] string pszPattern);
        void ReindexSearchRoot([MarshalAs(UnmanagedType.LPWStr)] string pszRootURL);
        void get_ConnectTimeout(out uint pdwConnectTimeout);
        void put_ConnectTimeout(uint dwConnectTimeout);
        void get_DataTimeout(out uint pdwDataTimeout);
        void put_DataTimeout(uint dwDataTimeout);
        void NumberOfItems(out int plCount);
        void NumberOfItemsToIndex(out int plIncrementalCount, out int plNotificationQueue, out int plHighPriorityQueue);
        void URLBeingIndexed([MarshalAs(UnmanagedType.LPWStr)] out string pszUrl);
        void GetURLIndexingState([MarshalAs(UnmanagedType.LPWStr)] string pszURL, out uint pdwState);
        void GetPersistentItemsChangedSink([MarshalAs(UnmanagedType.Interface)] out object ppISearchPersistentItemsChangedSink);
        void RegisterViewForNotification([MarshalAs(UnmanagedType.LPWStr)] string pszView, [MarshalAs(UnmanagedType.Interface)] object pViewChangedSink, out uint pdwCookie);
        void GetItemsChangedSink([MarshalAs(UnmanagedType.Interface)] object pISearchNotifyInlineSite, ref Guid riid, out IntPtr ppv, out Guid pGUIDCatalogResetSignature, out Guid pGUIDCheckPointSignature, out uint pdwLastCheckPointNumber);
        void UnregisterViewForNotification(uint dwCookie);
        void SetExtensionClusion([MarshalAs(UnmanagedType.LPWStr)] string pszExtension, [MarshalAs(UnmanagedType.Bool)] bool fExclude);
        void EnumerateExcludedExtensions([MarshalAs(UnmanagedType.Interface)] out object ppExtensions);
        void GetQueryHelper([MarshalAs(UnmanagedType.Interface)] out ISearchQueryHelper ppSearchQueryHelper);
    }

    [ComImport, Guid("AB310581-AC80-11D1-8DF3-00C04FB6EF63"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    public interface ISearchQueryHelper {
        void get_ConnectionString([MarshalAs(UnmanagedType.LPWStr)] out string pszConnectionString);
        void put_QueryContentLocale(uint lcid);
        void get_QueryContentLocale(out uint plcid);
        void put_QueryKeywordLocale(uint lcid);
        void get_QueryKeywordLocale(out uint plcid);
        void put_QueryTermExpansion(int expandTerms);
        void get_QueryTermExpansion(out int pExpandTerms);
        void put_QuerySyntax(int querySyntax);
        void get_QuerySyntax(out int pQuerySyntax);
        void put_QueryContentProperties([MarshalAs(UnmanagedType.LPWStr)] string pszContentProperties);
        void get_QueryContentProperties([MarshalAs(UnmanagedType.LPWStr)] out string ppszContentProperties);
        void put_QuerySelectColumns([MarshalAs(UnmanagedType.LPWStr)] string pszSelectColumns);
        void get_QuerySelectColumns([MarshalAs(UnmanagedType.LPWStr)] out string ppszSelectColumns);
        void put_QueryWhereRestrictions([MarshalAs(UnmanagedType.LPWStr)] string pszRestrictions);
        void get_QueryWhereRestrictions([MarshalAs(UnmanagedType.LPWStr)] out string ppszRestrictions);
        void put_QuerySorting([MarshalAs(UnmanagedType.LPWStr)] string pszSort);
        void get_QuerySorting([MarshalAs(UnmanagedType.LPWStr)] out string ppszSort);
        void GenerateSQLFromUserQuery([MarshalAs(UnmanagedType.LPWStr)] string pszQuery, [MarshalAs(UnmanagedType.LPWStr)] out string ppszSQL);
    }

    public class CatalogInfo {
        public string Version;
        public int Status;
        public int PausedReason;
        public int TotalItems;
        public int IncrementalToIndex;
        public int NotificationQueue;
        public int HighPriorityQueue;
        public string ConnectionString;
        public string SqlForFilenameAqs;
        public string SqlForTokenAqs;
        public uint CanaryUrlState;
    }

    public static CatalogInfo Probe(string canaryFileUrl, string filenameAqs, string tokenAqs) {
        var mgr = (ISearchManager)new CSearchManager();
        var info = new CatalogInfo();
        mgr.GetIndexerVersionStr(out info.Version);
        ISearchCatalogManager cat;
        mgr.GetCatalog("SystemIndex", out cat);
        cat.GetCatalogStatus(out info.Status, out info.PausedReason);
        cat.NumberOfItems(out info.TotalItems);
        cat.NumberOfItemsToIndex(out info.IncrementalToIndex, out info.NotificationQueue, out info.HighPriorityQueue);
        try { cat.GetURLIndexingState(canaryFileUrl, out info.CanaryUrlState); } catch { info.CanaryUrlState = 9999; }

        ISearchQueryHelper qh;
        cat.GetQueryHelper(out qh);
        qh.get_ConnectionString(out info.ConnectionString);
        qh.put_QuerySelectColumns("System.ItemPathDisplay, System.FileName, System.DateModified, System.Size");
        qh.GenerateSQLFromUserQuery(filenameAqs, out info.SqlForFilenameAqs);
        qh.GenerateSQLFromUserQuery(tokenAqs, out info.SqlForTokenAqs);
        return info;
    }
}
"@

$comInfo = $null
$comErr = $null
try {
    Add-Type -TypeDefinition $csCode -Language CSharp -ErrorAction Stop
} catch {
    if ($_.Exception.Message -notmatch 'already exists') {
        $comErr = $_.Exception.Message
    }
}

# 4. Create unmistakable canary file in Documents (AND check if Documents is indexed!)
$canaryName = "VEKLOM_WINDOWS_CANARY_001.txt"
$canaryToken = "veklom-canary-cobalt-77419"
$canaryPath = Join-Path $docsPath $canaryName
$canaryUrl = "file:" + ($canaryPath -replace '\\', '/')
Set-Content -Path $canaryPath -Value "VEKLOM Campaign 1.5 Canary Fixture`r`nUnique token: $canaryToken`r`nPurpose: Test Windows Search ISearchQueryHelper and SystemIndex coverage vs freshness." -Encoding UTF8

Write-Host "`n[6] Created Canary: $canaryPath" -ForegroundColor Yellow

if (-not $comErr) {
    try {
        $comInfo = [WinSearchProbe]::Probe($canaryUrl, "filename:$canaryName", $canaryToken)
        Write-Host "    Indexer Version:   $($comInfo.Version)"
        Write-Host "    Catalog Status:    $($comInfo.Status) (0=Idle, 1=Paused, 2=Recovering, 3=FullCrawl, 4=IncCrawl, 5=ProcessingNotif, 6=ShuttingDown)"
        Write-Host "    Paused Reason:     $($comInfo.PausedReason) (0=None, 1=HighIO, 2=HighCPU, 3=HighNTFSRate, 4=LowBattery, 5=LowMemory, 6=UserActive, 7=External)"
        Write-Host "    Total Items:       $($comInfo.TotalItems)"
        Write-Host "    Pending To Index:  inc=$($comInfo.IncrementalToIndex), notif=$($comInfo.NotificationQueue), highPri=$($comInfo.HighPriorityQueue)"
        Write-Host "    Canary URL State:  $($comInfo.CanaryUrlState) (0=Indexed, 1=NotIndexed, 2=Pending)"
        Write-Host "    ConnString:        $($comInfo.ConnectionString)"
        Write-Host "    ISearchQueryHelper SQL (filename): $($comInfo.SqlForFilenameAqs)"
        Write-Host "    ISearchQueryHelper SQL (token):    $($comInfo.SqlForTokenAqs)"
    } catch {
        $comErr = $_.Exception.Message
        Write-Warning "COM ISearchManager probe failed: $comErr"
    }
} else {
    Write-Warning "C# Add-Type failed: $comErr"
}

# 5. Poll up to 60 seconds (t = 0, 5, 10, 15, 20, 30, 45, 60s) to separate Coverage from Freshness
$pollSchedule = @(0, 5, 10, 15, 20, 30, 45, 60)
$pollLog = @()
$startTime = [System.Diagnostics.Stopwatch]::StartNew()
$connStr = if ($comInfo -and $comInfo.ConnectionString) { $comInfo.ConnectionString } else { 'Provider=Search.CollatorDSO;Extended Properties="Application=Windows";' }

$foundNameAt = $null
$foundTokenAt = $null

Write-Host "`n[7] Freshness Poll (up to 60s across Layer D ISearchQueryHelper SQL + Layer E Direct SQL):" -ForegroundColor Yellow
foreach ($targetSec in $pollSchedule) {
    $waitMs = ($targetSec * 1000) - [int]$startTime.ElapsedMilliseconds
    if ($waitMs -gt 0) { Start-Sleep -Milliseconds $waitMs }
    $elapsedSec = [math]::Round($startTime.Elapsed.TotalSeconds, 1)

    $qhName = if ($comInfo) { Invoke-WinSearchSql -Sql $comInfo.SqlForFilenameAqs -ConnStr $connStr } else { $null }
    $qhTok  = if ($comInfo) { Invoke-WinSearchSql -Sql $comInfo.SqlForTokenAqs -ConnStr $connStr } else { $null }
    $dirName = Invoke-WinSearchSql -Sql "SELECT System.ItemPathDisplay, System.FileName FROM SystemIndex WHERE System.FileName = '$canaryName'" -ConnStr $connStr
    $dirTok  = Invoke-WinSearchSql -Sql "SELECT System.ItemPathDisplay, System.FileName FROM SystemIndex WHERE CONTAINS('`"$canaryToken`"')" -ConnStr $connStr

    $catStatus = $null
    $catPaused = $null
    $urlState = $null
    if ($comInfo) {
        try {
            $snap = [WinSearchProbe]::Probe($canaryUrl, "filename:$canaryName", $canaryToken)
            $catStatus = $snap.Status
            $catPaused = $snap.PausedReason
            $urlState = $snap.CanaryUrlState
        } catch {}
    }

    if ($null -eq $foundNameAt -and (($qhName -and $qhName.Count -gt 0) -or $dirName.Count -gt 0)) { $foundNameAt = $elapsedSec }
    if ($null -eq $foundTokenAt -and (($qhTok -and $qhTok.Count -gt 0) -or $dirTok.Count -gt 0)) { $foundTokenAt = $elapsedSec }

    Write-Host ("    t={0,4:N1}s | catStatus={1} paused={2} urlState={3} | QH_name={4} QH_tok={5} | Direct_name={6} Direct_tok={7}" -f `
        $elapsedSec, $catStatus, $catPaused, $urlState, `
        $(if ($qhName) { $qhName.Count } else { -1 }), `
        $(if ($qhTok) { $qhTok.Count } else { -1 }), `
        $dirName.Count, $dirTok.Count)

    $pollLog += [PSCustomObject]@{
        elapsed_sec   = $elapsedSec
        catalog_status = $catStatus
        paused_reason = $catPaused
        canary_url_state = $urlState
        qh_name_count = if ($qhName) { $qhName.Count } else { $null }
        qh_name_err   = if ($qhName) { $qhName.Error } else { $null }
        qh_tok_count  = if ($qhTok) { $qhTok.Count } else { $null }
        qh_tok_err    = if ($qhTok) { $qhTok.Error } else { $null }
        direct_name_count = $dirName.Count
        direct_name_err   = $dirName.Error
        direct_tok_count  = $dirTok.Count
        direct_tok_err    = $dirTok.Error
    }

    if ($null -ne $foundNameAt -and $null -ne $foundTokenAt) {
        Write-Host "    >>> Both filename AND content token indexed! Stopping poll early." -ForegroundColor Green
        break
    }
}

# Clean up canary file
Remove-Item -Path $canaryPath -Force -ErrorAction SilentlyContinue

$result = [PSCustomObject]@{
    timestamp_utc    = (Get-Date).ToUniversalTime().ToString("o")
    wsearch_service  = [PSCustomObject]@{ status = "$($svc.Status)"; start_type = "$($svc.StartType)" }
    documents_path   = $docsPath
    txt_persistent_handler = $txtFilter
    working_set_rules = ($scopeRules | Where-Object { $_.Source -eq 'WorkingSetRules' })
    baseline_global_top5 = $baseAll
    baseline_docs_top5   = $baseDocs
    baseline_bench_top5  = $baseBench
    com_probe        = $comInfo
    com_error        = $comErr
    found_name_sec   = $foundNameAt
    found_token_sec  = $foundTokenAt
    poll_log         = $pollLog
}

$result | ConvertTo-Json -Depth 6 | Set-Content -Path $outJson -Encoding UTF8
Write-Host "`nSaved Campaign 1.5 diagnostic to $outJson" -ForegroundColor Cyan
