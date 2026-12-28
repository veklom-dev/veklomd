function Assert-ReleaseBinary($Path,$Digest,$Signer) {
    if ($Digest -notmatch '^[a-fA-F0-9]{64}$' -or $Signer -notmatch '^[a-fA-F0-9]{40}$') {
        throw 'Supply approved SHA256 and signer certificate thumbprint from trusted release records.'
    }
    if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ne $Digest) { throw 'Binary digest mismatch' }
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $Signer) {
        throw 'Untrusted binary or publisher'
    }
}
function Set-ServerConfig($Path,$RootKey,$Entry) {
    $ErrorActionPreference = 'Stop'
    $dir = Split-Path -Parent $Path
    [IO.Directory]::CreateDirectory($dir) | Out-Null
    $exists = [IO.File]::Exists($Path)
    $config = [ordered]@{}
    if ($exists) {
        $original = [IO.File]::ReadAllText($Path)
        $config = ConvertFrom-Json -InputObject $original -AsHashtable -DateKind String -NoEnumerate
        if ($config -isnot [Collections.IDictionary]) { throw 'Expected a JSON object' }
    }
    if (!$config.Contains($RootKey)) { $config[$RootKey] = [ordered]@{} }
    $servers = $config[$RootKey]
    if ($servers -isnot [Collections.IDictionary]) { throw 'Invalid server collection' }
    if ($servers.Contains('veklomd')) {
        if ((ConvertTo-Json $servers['veklomd'] -Compress -Depth 100) -ceq (ConvertTo-Json $Entry -Compress -Depth 100)) { return }
        throw 'Existing veklomd registration differs. Review before replacing.'
    }
    $servers['veklomd'] = $Entry
    $json = ConvertTo-Json $config -Depth 100 -WarningAction Stop
    $tmp = "$Path.$([guid]::NewGuid()).tmp"
    try {
        [IO.File]::WriteAllText($tmp,$json)
        if ($exists) {
            if ([IO.File]::ReadAllText($Path) -cne $original) { throw 'Concurrent edit detected' }
            [IO.File]::Replace($tmp,$Path,"$tmp.bak")
        } else { [IO.File]::Move($tmp,$Path) }
    } finally { if ([IO.File]::Exists($tmp)) { [IO.File]::Delete($tmp) } }
}
