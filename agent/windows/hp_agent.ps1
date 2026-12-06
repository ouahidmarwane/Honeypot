<#
Agent de la VM leurre Windows : lit Sysmon et le journal Sécurité, envoie les événements au collecteur.

PowerShell 5.1 (inclus dans Windows 10/11), rien d'autre à installer que Sysmon.
Lancé par la tâche planifiée « hp-agent » (compte SYSTEM) créée par install_windows.ps1.

Événements produits (même format que l'agent Linux, voir collector/ingest.py) :
  login  Sécurité 4624 / 4625     connexions distantes réussies et échouées (RDP, SMB)
  exec   Sysmon 1                  chaque programme lancé avec sa ligne de commande complète
  net    Sysmon 3                  connexions sortantes (C2, téléchargement, minage)
  file   Sysmon 11                 fichiers créés aux emplacements surveillés
  reg    Sysmon 13                 clés de registre de persistance modifiées
#>
param(
    [string]$Collector,
    [string]$Sensor,
    [string]$TokenFile = "$env:ProgramData\hp-agent\token",
    [string]$StateFile = "$env:ProgramData\hp-agent\state.json",
    [int]$Interval = 3,
    [switch]$Once,
    [switch]$LoadOnly  # tests : définit les fonctions sans lancer la boucle
)
$ErrorActionPreference = "Stop"
$SysmonLog = "Microsoft-Windows-Sysmon/Operational"
$Me = $PID
# chaînes en ASCII : PowerShell 5.1 lit les scripts sans BOM en ANSI
$RemoteLogon = @{ "3" = "smb"; "8" = "cleartext"; "10" = "rdp" }

function Load-State {
    if (Test-Path $StateFile) {
        try { $s = Get-Content -Raw $StateFile | ConvertFrom-Json; return @{ sysmon = [long]$s.sysmon; security = [long]$s.security } } catch {}
    }
    # premier lancement : on part de maintenant (pas de rejeu de l'historique)
    return @{ sysmon = (Last-Record $SysmonLog); security = (Last-Record "Security") }
}

function Last-Record([string]$log) {
    try { return [long](Get-WinEvent -LogName $log -MaxEvents 1 -ErrorAction Stop).RecordId } catch { return 0 }
}

function Save-State($state) {
    ($state | ConvertTo-Json -Compress) | Set-Content -Encoding ASCII $StateFile
}

function Read-New([string]$log, [long]$after, [string]$ids) {
    $xpath = "*[System[EventRecordID > $after and ($ids)]]"
    try { return @(Get-WinEvent -LogName $log -FilterXPath $xpath -MaxEvents 2000 -ErrorAction Stop | Sort-Object RecordId) }
    catch { return @() }  # aucun événement (ou journal absent)
}

function Get-EventFields($e) {
    $d = @{}
    foreach ($n in ([xml]$e.ToXml()).Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
    return $d
}

function Ts($e) { return $e.TimeCreated.ToUniversalTime().ToString("o") }
function Lid($v) { if ($v) { return $v.ToLower() } else { return $null } }

function Convert-Sysmon($e) {
    $d = Get-EventFields $e
    if ([int]$d.ProcessId -eq $Me) { return $null }  # l'agent ne se surveille pas lui-même
    $base = @{ ts = (Ts $e); pid = [int]$d.ProcessId; exe = $d.Image; guid = $d.ProcessGuid; user = $d.User }
    switch ($e.Id) {
        1 {
            if ([int]$d.ParentProcessId -eq $Me) { return $null }
            $base.type = "exec"; $base.ppid = [int]$d.ParentProcessId; $base.pguid = $d.ParentProcessGuid
            $base.cmdline = $d.CommandLine; $base.argv = @($d.CommandLine); $base.cwd = $d.CurrentDirectory
            $base.ses = Lid $d.LogonId; $base.integrity = $d.IntegrityLevel; $base.hashes = $d.Hashes
            $base.parent = $d.ParentImage
            return $base
        }
        3 {
            if ($d.Initiated -ne "true") { return $null }
            $base.type = "net"; $base.dst_ip = $d.DestinationIp; $base.dst_port = [int]$d.DestinationPort
            return $base
        }
        11 { $base.type = "file"; $base.path = $d.TargetFilename; $base.op = "creation"; return $base }
        13 { $base.type = "reg"; $base.path = $d.TargetObject; $base.value = $d.Details; return $base }
    }
    return $null
}

function Convert-Security($e) {
    $d = Get-EventFields $e
    $type = [string]$d.LogonType
    if (-not $RemoteLogon.ContainsKey($type)) { return $null }  # ouvertures locales et services ignorées
    $ip = $d.IpAddress
    if (-not $ip -or $ip -eq "-" -or $ip -eq "::1" -or $ip -eq "127.0.0.1") { return $null }
    $user = if ($d.TargetDomainName -and $d.TargetDomainName -ne "-") { "$($d.TargetDomainName)\$($d.TargetUserName)" } else { $d.TargetUserName }
    $ev = @{ type = "login"; ts = (Ts $e); user = $user; ip = $ip; method = $RemoteLogon[$type]; ok = ($e.Id -eq 4624) }
    if ($e.Id -eq 4624) { $ev.ses = Lid $d.TargetLogonId; $ev.linked = Lid $d.TargetLinkedLogonId }
    return $ev
}

$Queue = New-Object System.Collections.ArrayList
function Send-Queue {
    while ($Queue.Count -gt 0) {
        $n = [Math]::Min(500, $Queue.Count)
        $batch = $Queue.GetRange(0, $n).ToArray()
        $json = ConvertTo-Json -InputObject @{ events = $batch } -Depth 4 -Compress
        try {
            Invoke-RestMethod -Uri $Url -Method Post -TimeoutSec 10 -ContentType "application/json; charset=utf-8" `
                -Headers @{ Authorization = "Bearer $Token"; "X-Sensor" = $Sensor } `
                -Body ([Text.Encoding]::UTF8.GetBytes($json)) | Out-Null
        } catch {
            Write-Warning "[hp-agent] collector unreachable ($($_.Exception.Message)), $($Queue.Count) events queued"
            if ($Queue.Count -gt 20000) { $Queue.RemoveRange(0, $Queue.Count - 20000) }  # tampon borné
            return
        }
        $Queue.RemoveRange(0, $n)
    }
}

if ($LoadOnly) { return }
if (-not $Collector -or -not $Sensor) { throw "Usage: hp_agent.ps1 -Collector http://HOST:8443 -Sensor NAME" }
$Token = (Get-Content -Raw $TokenFile).Trim()
$Url = $Collector.TrimEnd("/") + "/v1/events"
$State = Load-State
while ($true) {
    $events = @()
    foreach ($e in (Read-New "Security" $State.security "EventID=4624 or EventID=4625")) {
        $State.security = [long]$e.RecordId
        $events += , @{ order = $e.TimeCreated; ev = (Convert-Security $e) }
    }
    foreach ($e in (Read-New $SysmonLog $State.sysmon "EventID=1 or EventID=3 or EventID=11 or EventID=13")) {
        $State.sysmon = [long]$e.RecordId
        $events += , @{ order = $e.TimeCreated; ev = (Convert-Sysmon $e) }
    }
    # la connexion doit arriver avant les commandes de la session : tri chronologique des deux journaux
    foreach ($x in ($events | Where-Object { $_.ev } | Sort-Object { $_.order })) { [void]$Queue.Add($x.ev) }
    if ($Queue.Count -gt 0) { Send-Queue }
    Save-State $State
    if ($Once) { break }
    Start-Sleep -Seconds $Interval
}
