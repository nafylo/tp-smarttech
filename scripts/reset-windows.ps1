#Requires -RunAsAdministrator
param(
  [string]$Group = "Direction-Grp",
  [string]$User  = "dg-win",
  [string]$Path  = "C:\Partages\Direction",
  [string]$Share = "Direction"
)
$ErrorActionPreference = "SilentlyContinue"
Remove-SmbShare -Name $Share -Force
Remove-NetFirewallRule -Name "TP-SMB-In"
Get-DnsClientNrptRule | Where-Object { $_.Namespace -contains ".glsi.lan" } | Remove-DnsClientNrptRule -Force
Remove-LocalUser -Name $User
Remove-LocalGroup -Name $Group
Remove-Item -Path "C:\Partages" -Recurse -Force
Clear-DnsClientCache
Write-Host "PC-WIN remis en etat (SMB1 reste desactive, c'est le defaut de Windows 11)"
