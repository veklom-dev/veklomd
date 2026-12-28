#requires -Version 7.5
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/Deployment.ps1"
$dir = (New-TemporaryFile).FullName
Remove-Item -LiteralPath $dir
[IO.Directory]::CreateDirectory($dir) | Out-Null
function Confirm-Rejection($Action,$Pattern) {
    try { & $Action } catch { if ($_.Exception.Message -match $Pattern) { return }; throw }
    throw "Expected refusal matching $Pattern"
}
try {
    $path = "$dir/test.json"
    $entry = [ordered]@{command='example.exe'; args=@('mcp')}
    $before = '{"other":"2026-12-28T00:00:00Z","servers":{"other":{"args":[1]}}}'
    [IO.File]::WriteAllText($path,$before)
    Set-ServerConfig $path servers $entry
    Set-ServerConfig $path servers $entry
    $result = Get-Content $path -Raw | ConvertFrom-Json -DateKind String
    if ($result.other -cne '2026-12-28T00:00:00Z' -or $result.servers.other.args[0] -ne 1 -or $result.servers.veklomd.command -ne 'example.exe') { throw 'Merge failure' }
    $backup = @(Get-ChildItem $dir -Filter '*.bak')
    if ($backup.Count -ne 1 -or [IO.File]::ReadAllText($backup[0].FullName) -cne $before) { throw 'Backup or idempotence failure' }
    foreach ($bad in @('[]','{"servers":false}','{"servers":{"veklomd":{}}}','{')) {
        [IO.File]::WriteAllText($path,$bad)
        Confirm-Rejection { Set-ServerConfig $path servers $entry } 'Expected|Invalid|differs|JSON'
        if ([IO.File]::ReadAllText($path) -cne $bad) { throw 'Invalid input changed' }
    }
    Confirm-Rejection { Assert-ReleaseBinary $path '' '' } 'Supply'
    Confirm-Rejection { Assert-ReleaseBinary $path ('0'*64) ('0'*40) } 'mismatch'
    & "$PSScriptRoot/install-mcp.ps1" -DryRun -DataDir "$dir/data" 6>$null
    & "$PSScriptRoot/register-task.ps1" -WatchRoot $dir -DryRun -DataDir "$dir/data" 6>$null
    if (Test-Path "$dir/data") { throw 'Dry run wrote data' }
    'PASS merge, backup, repeat install, four invalid/conflicting inputs, missing pins, wrong hash and both dry runs'
} finally {
    if ([IO.Path]::GetDirectoryName($dir) -eq [IO.Path]::GetTempPath().TrimEnd('\','/')) {Remove-Item -LiteralPath $dir -Recurse -Force}
}
