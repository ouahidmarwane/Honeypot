param([string]$VmIp = "192.168.44.137")
Get-NetIPAddress -AddressFamily IPv4 | Select-Object InterfaceAlias, IPAddress | Format-Table -AutoSize
"VMware vmrun     : " + (Test-Path "C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe")
"VirtualBox       : " + (Test-Path "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe")
"Ping $VmIp : " + (Test-Connection $VmIp -Count 1 -Quiet)
