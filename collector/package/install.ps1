# Installs the collector on Windows as a scheduled task that starts with the computer and runs as LOCAL SERVICE, an
# account with few rights. Nothing starts and nothing is scanned until you change collector.json and enroll.
#   PowerShell as administrator:  .\install.ps1        remove:  .\install.ps1 -Remove
param([switch]$Remove)
$ErrorActionPreference = "Stop"
$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Run PowerShell as administrator" }
$program = "$env:ProgramFiles\QuantumGuard"; $data = "$env:ProgramData\QuantumGuard"; $exe = "$program\quantumguard-collector.exe"; $task = "QuantumGuardCollector"
if ($Remove) {
  Stop-ScheduledTask $task -ErrorAction SilentlyContinue; Unregister-ScheduledTask $task -Confirm:$false -ErrorAction SilentlyContinue
  Remove-Item $program -Recurse -Force -ErrorAction SilentlyContinue
  Write-Host "Removed. Settings and identity are still in $data. Delete that folder, and revoke the collector on the website."
  exit
}
$name = "quantumguard-collector-windows-amd64.exe"
$want = ((Get-Content "$PSScriptRoot\SHA256SUMS") -match "[ *]$([regex]::Escape($name))$" | Select-Object -First 1) -split " " | Select-Object -First 1
if ((Get-FileHash "$PSScriptRoot\$name" -Algorithm SHA256).Hash -ne $want) { throw "$name is damaged. Nothing was installed." }
New-Item -ItemType Directory -Force $program, $data | Out-Null
Copy-Item "$PSScriptRoot\$name" $exe -Force
# Only administrators, the system and the collector's account may open the folder with its key
& icacls $data /inheritance:r /grant "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-19:(OI)(CI)M" | Out-Null
if (-not (Test-Path "$data\collector.json")) { & $exe init | Out-Null }
& icacls "$data\collector.json" /inheritance:r /grant "*S-1-5-32-544:F" "*S-1-5-18:F" "*S-1-5-19:R" | Out-Null
$settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -Priority 8
Register-ScheduledTask $task -Force -Action (New-ScheduledTaskAction -Execute $exe -Argument "run") -Trigger (New-ScheduledTaskTrigger -AtStartup) -Principal (New-ScheduledTaskPrincipal -UserId "S-1-5-19" -LogonType ServiceAccount) -Settings $settings | Out-Null
Write-Host @"
Installed. Next:
  1. notepad $data\collector.json                 set api and allow_networks
  2. & "$exe" preview network        see what would be sent
  3. & "$exe" enroll CODE
  4. Start-ScheduledTask $task
"@
