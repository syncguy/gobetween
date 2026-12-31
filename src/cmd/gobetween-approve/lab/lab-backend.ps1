# Windows PowerShell 2.0 compatible. Loopback only, no external network.
$ErrorActionPreference = 'Stop'
$listener = New-Object System.Net.Sockets.TcpListener -ArgumentList @([System.Net.IPAddress]::Loopback, 19450)
$listener.Start()
Write-Host 'LAB backend on 127.0.0.1:19450. Ctrl+C to stop.'
try {
    while ($true) {
        $client = $listener.AcceptTcpClient()
        try {
            Write-Host ('Backend connection accepted at ' + (Get-Date))
            $ascii = [Text.Encoding]::ASCII
            $bytes = $ascii.GetBytes("LAB OK`r`n")
            $stream = $client.GetStream()
            $stream.Write($bytes, 0, $bytes.Length)
        } finally { $client.Close() }
    }
} finally { $listener.Stop() }
