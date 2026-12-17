$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$path = Join-Path $root '.env'
if (Test-Path $path) { Write-Output '.env already exists; unchanged.'; exit 0 }
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try {
    $lines = foreach ($name in @('BOOTSTRAP','MIGRATOR','RUNTIME')) {
        $bytes = New-Object byte[] 32
        $rng.GetBytes($bytes)
        $hex = [BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
        "PLATFORM_${name}_PASSWORD=$hex"
    }
    $file = [System.IO.File]::Open($path, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try {
        $data = [System.Text.Encoding]::ASCII.GetBytes(($lines -join "`n") + "`n")
        $file.Write($data, 0, $data.Length)
    } finally { $file.Dispose() }
} finally { $rng.Dispose() }
Write-Output 'Local .env created. Keep it private and restrict access to your Windows account.'
