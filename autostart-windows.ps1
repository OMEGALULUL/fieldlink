# Makes FieldLink start with Windows, without anyone logged in, and opens the firewall for it.
# Run start-windows.bat once first and create your admin account. Then right-click this file > Run with PowerShell.
$ErrorActionPreference = 'Stop'
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Start-Process powershell -Verb RunAs -ArgumentList "-NoExit -ExecutionPolicy Bypass -File `"$PSCommandPath`""
  exit
}
$dir = $PSScriptRoot
$py = Join-Path $dir '.venv\Scripts\python.exe'
if (-not (Test-Path (Join-Path $dir 'data\fieldlink.db'))) { throw 'Run start-windows.bat first and create the admin account.' }
$base = & $py -c "import sys; print(sys.base_prefix)"
if ($base -like "$env:SystemDrive\Users\*") { throw "Python is installed for one user only ($base). Reinstall it with 'Install for all users', delete the .venv folder, and run start-windows.bat again." }
if ($dir -like "$env:SystemDrive\Users\*") { throw 'Move the FieldLink folder out of your user folder first, for example to C:\FieldLink.' }

# Only administrators and the service itself may read or change this folder: it holds the antenna passwords.
icacls $dir /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-19:(OI)(CI)RX' | Out-Null
icacls "$dir\*" /reset /T /C /Q | Out-Null
icacls "$dir\data" /grant '*S-1-5-19:(OI)(CI)M' | Out-Null

$action = New-ScheduledTaskAction -Execute $py -Argument '-B run.py' -WorkingDirectory $dir
$who = New-ScheduledTaskPrincipal -UserId 'S-1-5-19' -LogonType ServiceAccount
$how = New-ScheduledTaskSettingsSet -ExecutionTimeLimit 0 -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName 'FieldLink' -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -Principal $who -Settings $how -Force | Out-Null

Get-NetFirewallRule -DisplayName 'FieldLink' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName 'FieldLink' -Direction Inbound -Protocol TCP -LocalPort @('8450', '8801-8810') -Action Allow -Profile Private, Domain | Out-Null
Start-ScheduledTask -TaskName 'FieldLink'
Write-Host 'Done. Close the start-windows.bat window if it is still open, then restart the PC once to check it comes back by itself.'
