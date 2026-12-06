$files = Get-ChildItem -Path (Join-Path $PSScriptRoot "..\agent\windows") -Filter *.ps1
$bad = 0
foreach ($f in $files) {
    $errs = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$errs)
    if ($errs.Count) { $bad++; $errs | ForEach-Object { "$($f.Name):$($_.Extent.StartLineNumber) $($_.Message)" } }
    else { "$($f.Name): OK" }
}
[xml](Get-Content -Raw (Join-Path $PSScriptRoot "..\agent\windows\sysmon-honeypot.xml")) | Out-Null
"sysmon-honeypot.xml: XML OK"
exit $bad
