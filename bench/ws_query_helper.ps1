# Official Windows Search Lane 1 Runner via COM ISearchManager -> SystemIndex -> ISearchQueryHelper
# Accepts a JSON file of AQS queries, generates official SQL via ISearchQueryHelper::GenerateSQLFromUserQuery,
# executes against ISearchQueryHelper::get_ConnectionString, and returns raw results + live catalog status.
param(
    [Parameter(Mandatory=$true)][string]$QueriesJsonPath,
    [Parameter(Mandatory=$true)][string]$OutputJsonPath,
    [int]$MaxRows = 200
)

$ErrorActionPreference = 'Continue'

$csCode = @"
using System;
using System.Runtime.InteropServices;

public static class WinSearchLane1 {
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

    public class CatalogSnap {
        public string Version;
        public int Status;
        public int PausedReason;
        public int TotalItems;
        public int IncrementalToIndex;
        public int NotificationQueue;
        public int HighPriorityQueue;
        public string ConnectionString;
    }

    public static CatalogSnap GetStatus() {
        var mgr = (ISearchManager)new CSearchManager();
        var s = new CatalogSnap();
        mgr.GetIndexerVersionStr(out s.Version);
        ISearchCatalogManager cat;
        mgr.GetCatalog("SystemIndex", out cat);
        cat.GetCatalogStatus(out s.Status, out s.PausedReason);
        cat.NumberOfItems(out s.TotalItems);
        cat.NumberOfItemsToIndex(out s.IncrementalToIndex, out s.NotificationQueue, out s.HighPriorityQueue);
        ISearchQueryHelper qh;
        cat.GetQueryHelper(out qh);
        qh.get_ConnectionString(out s.ConnectionString);
        return s;
    }

    public static string GenerateSql(string aqsQuery, string whereRestriction) {
        var mgr = (ISearchManager)new CSearchManager();
        ISearchCatalogManager cat;
        mgr.GetCatalog("SystemIndex", out cat);
        ISearchQueryHelper qh;
        cat.GetQueryHelper(out qh);
        qh.put_QuerySelectColumns("System.ItemPathDisplay, System.FileName, System.FileExtension, System.DateModified, System.Size");
        if (!string.IsNullOrEmpty(whereRestriction)) {
            qh.put_QueryWhereRestrictions(whereRestriction);
        }
        string sql;
        qh.GenerateSQLFromUserQuery(aqsQuery, out sql);
        return sql;
    }
}
"@

try {
    Add-Type -TypeDefinition $csCode -Language CSharp -ErrorAction Stop
} catch {
    if ($_.Exception.Message -notmatch 'already exists') {
        throw
    }
}

$snap = [WinSearchLane1]::GetStatus()
$connStr = $snap.ConnectionString
$queries = Get-Content -Path $QueriesJsonPath -Raw -Encoding UTF8 | ConvertFrom-Json

$results = @()
$conn = New-Object -ComObject ADODB.Connection
$conn.CommandTimeout = 20
$conn.Open($connStr)

foreach ($q in $queries) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $paths = @()
    $err = $null
    $genSql = ""
    try {
        $whereRestr = if ($q.where_restriction) { [string]$q.where_restriction } else { "" }
        $genSql = [WinSearchLane1]::GenerateSql([string]$q.aqs, $whereRestr)
        $rs = $conn.Execute($genSql)
        while (-not $rs.EOF) {
            $p = $rs.Fields.Item("System.ItemPathDisplay").Value
            if ($p) { $paths += [string]$p }
            $rs.MoveNext()
            if ($paths.Count -ge $MaxRows) { break }
        }
        $rs.Close()
    } catch {
        $err = $_.Exception.Message
    }
    $sw.Stop()
    $results += [PSCustomObject]@{
        query_id      = $q.query_id
        aqs           = $q.aqs
        generated_sql = $genSql
        latency_ms    = [math]::Round($sw.Elapsed.TotalMilliseconds, 2)
        count         = $paths.Count
        paths         = $paths
        error         = $err
    }
}

$conn.Close()

$outObj = [PSCustomObject]@{
    timestamp_utc  = (Get-Date).ToUniversalTime().ToString("o")
    catalog_status = $snap
    results        = $results
}

$outObj | ConvertTo-Json -Depth 6 | Set-Content -Path $OutputJsonPath -Encoding UTF8
Write-Host "Lane 1 ISearchQueryHelper completed $($results.Count) queries (TotalItems=$($snap.TotalItems), Status=$($snap.Status), NotifQueue=$($snap.NotificationQueue))"
