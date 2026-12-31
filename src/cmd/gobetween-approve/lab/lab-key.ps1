# Windows PowerShell 2.0 compatible. Creates a fresh key only; never overwrites.
$ErrorActionPreference = 'Stop'
$path = Join-Path (Get-Location).Path 'approval.key'
$bytes = New-Object byte[] 32
$rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
$hex = ([BitConverter]::ToString($bytes)).Replace('-', '').ToLowerInvariant()
$stream = [IO.File]::Open($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
try {
    $encoded = [Text.Encoding]::ASCII.GetBytes($hex)
    $stream.Write($encoded, 0, $encoded.Length)
} finally { $stream.Close() }
Write-Host 'Fresh laboratory approval.key created; contents not displayed.'
