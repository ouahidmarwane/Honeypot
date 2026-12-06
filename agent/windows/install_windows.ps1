<#
Installe le capteur de la VM leurre Windows (à lancer dans la VM, PowerShell en administrateur).

  1. Télécharger Sysmon depuis le site de Microsoft (Sysinternals) et placer Sysmon64.exe dans ce dossier
  2. powershell -ExecutionPolicy Bypass -File .\install_windows.ps1 -Collector http://192.168.44.1:8443 -Sensor vm-win-01 -Token <jeton>

Ce que fait le script :
  - installe Sysmon avec sysmon-honeypot.xml (ou met à jour sa configuration)
  - active l'audit des ouvertures de session (4624 / 4625)
  - copie l'agent dans C:\ProgramData\hp-agent, jeton lisible par SYSTEM et Administrateurs seulement
  - crée la tâche planifiée « hp-agent » (SYSTEM, au démarrage, redémarrage automatique)
#>
param(
    [Parameter(Mandatory = $true)][string]$Collector,
    [Parameter(Mandatory = $true)][string]$Sensor,
    [Parameter(Mandatory = $true)][string]$Token,
    [string]$SysmonExe = (Join-Path $PSScriptRoot "Sysmon64.exe")
)
$ErrorActionPreference = "Stop"

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw "Run this script from an elevated PowerShell (Run as administrator)." }

# 1. Sysmon
$config = Join-Path $PSScriptRoot "sysmon-honeypot.xml"
if (Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue) {
    Write-Host "[1/4] Sysmon already installed: updating configuration"
    & "$env:SystemRoot\Sysmon64.exe" -c $config | Out-Null
} else {
    if (-not (Test-Path $SysmonExe)) { throw "Sysmon64.exe not found next to this script. Download Sysmon from Microsoft Sysinternals first." }
    Write-Host "[1/4] Installing Sysmon"
    & $SysmonExe -accepteula -i $config | Out-Null
}
if (-not (Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue)) { throw "Sysmon installation failed." }

# 2. Audit des ouvertures de session (GUID de la sous-catégorie « Logon » : indépendant de la langue)
Write-Host "[2/4] Enabling logon auditing (4624/4625)"
auditpol /set /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable | Out-Null

# 3. Agent et jeton
Write-Host "[3/4] Installing agent in $env:ProgramData\hp-agent"
$dir = Join-Path $env:ProgramData "hp-agent"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
Copy-Item (Join-Path $PSScriptRoot "hp_agent.ps1") $dir -Force
$tokenFile = Join-Path $dir "token"
Set-Content -Path $tokenFile -Value $Token -Encoding ASCII -NoNewline
# SID au lieu des noms (« Administrateurs » sur un Windows français) : SYSTEM et Administrateurs uniquement
icacls $dir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null

# 4. Tâche planifiée
Write-Host "[4/4] Registering scheduled task hp-agent"
$taskArgs = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$dir\hp_agent.ps1`" -Collector `"$Collector`" -Sensor `"$Sensor`""
$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $taskArgs
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "S-1-5-18" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Unregister-ScheduledTask -TaskName "hp-agent" -Confirm:$false -ErrorAction SilentlyContinue
Register-ScheduledTask -TaskName "hp-agent" -Action $action -Trigger $trigger -Principal $principal -Settings $settings | Out-Null
Start-ScheduledTask -TaskName "hp-agent"

try {
    $h = Invoke-RestMethod -Uri ($Collector.TrimEnd("/") + "/v1/health") -TimeoutSec 5
    Write-Host "Collector reachable: OK. The sensor turns green in the dashboard (Capteurs VM) on its first event."
} catch {
    Write-Warning "Collector NOT reachable at $Collector : check that it listens on this network and that the host firewall allows the port."
}
