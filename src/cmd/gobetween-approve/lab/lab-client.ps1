# Windows PowerShell 2.0 compatible; only the two isolated lab ports are permitted.
param([int]$Port = 19410)
$ErrorActionPreference = 'Stop'
if (($Port -ne 19410) -and ($Port -ne 19411)) { throw 'Only LAB ports 19410 and 19411' }
$c = New-Object System.Net.Sockets.TcpClient
try {
    $c.Connect('127.0.0.1', $Port)
    $s = $c.GetStream(); $s.ReadTimeout = 35000
    $r = New-Object IO.StreamReader -ArgumentList $s
    $line = $r.ReadLine()
    if ($line -eq 'LAB OK') { Write-Host 'LAB OK: backend reached' }
    elseif ($line -eq $null) { Write-Host 'LAB CLOSED: no backend greeting; check operator/gateway logs' }
    else { Write-Host ('UNEXPECTED: ' + $line) }
} catch { Write-Host ('LAB FAILED/CLOSED: ' + $_.Exception.Message) } finally { $c.Close() }
