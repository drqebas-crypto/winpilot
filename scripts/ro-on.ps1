# winpilot read-only toggle: writes the local mode file the driver reads.
$dir = if ($env:WINPILOT_HOME) { $env:WINPILOT_HOME } else { Join-Path $env:USERPROFILE ".winpilot" }
New-Item -ItemType Directory -Force -Path $dir | Out-Null
Set-Content -Path (Join-Path $dir "winpilot-mode.txt") -Value "readonly" -Encoding ascii
Write-Host "winpilot mode: readonly"
