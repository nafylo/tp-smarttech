#Requires -RunAsAdministrator
param(
  [string]$Group  = "Direction-Grp",
  [string]$User   = "dg-win",
  [string]$Path   = "C:\Partages\Direction",
  [string]$Share  = "Direction",
  [string]$Dns    = "172.16.242.10",
  [string]$Subnet = "172.16.242.0/24"
)
$ErrorActionPreference = "Stop"

# 1. Groupe et utilisateur (le mot de passe est demande, jamais ecrit)
if (-not (Get-LocalGroup -Name $Group -ErrorAction SilentlyContinue)) {
  New-LocalGroup -Name $Group -Description "Direction SMARTTECH" | Out-Null
}
if (-not (Get-LocalUser -Name $User -ErrorAction SilentlyContinue)) {
  $pw = Read-Host "Mot de passe pour $User" -AsSecureString
  New-LocalUser -Name $User -Password $pw -PasswordNeverExpires -UserMayNotChangePassword | Out-Null
}
if (-not (Get-LocalGroupMember -Group $Group -Member $User -ErrorAction SilentlyContinue)) {
  Add-LocalGroupMember -Group $Group -Member $User
}

# 2. Dossier et droits NTFS (heritage coupe, seul le groupe a Modifier)
New-Item -ItemType Directory -Path $Path -Force | Out-Null
icacls $Path /inheritance:r | Out-Null
icacls $Path /grant "Administrators:(OI)(CI)F" "SYSTEM:(OI)(CI)F" "${Group}:(OI)(CI)M" | Out-Null

# 3. Partage et droits de partage (plus de Everyone)
if (Get-SmbShare -Name $Share -ErrorAction SilentlyContinue) { Remove-SmbShare -Name $Share -Force }
New-SmbShare -Name $Share -Path $Path -FullAccess $Group | Out-Null
Revoke-SmbShareAccess -Name $Share -AccountName Everyone -Force -ErrorAction SilentlyContinue | Out-Null

# 4. SMBv1 desactive, signature obligatoire
Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
Set-SmbServerConfiguration -EnableSecuritySignature $true -RequireSecuritySignature $true -Force

# 5. Pare-feu : 445 uniquement depuis le reseau du TP
if (-not (Get-NetFirewallRule -Name "TP-SMB-In" -ErrorAction SilentlyContinue)) {
  New-NetFirewallRule -Name "TP-SMB-In" -DisplayName "TP SMB 445 reseau TP" -Direction Inbound -Protocol TCP -LocalPort 445 -RemoteAddress $Subnet -Action Allow -Profile Any | Out-Null
}

# 6. Regle DNS ciblee
if (-not (Get-DnsClientNrptRule | Where-Object { $_.Namespace -contains ".glsi.lan" })) {
  Add-DnsClientNrptRule -Namespace ".glsi.lan" -NameServers $Dns | Out-Null
}

Get-SmbShare -Name $Share | Format-List Name, Path
Get-SmbShareAccess -Name $Share
Get-SmbServerConfiguration | Format-List EnableSMB1Protocol, RequireSecuritySignature
Write-Host "smb-windows.ps1 termine"
