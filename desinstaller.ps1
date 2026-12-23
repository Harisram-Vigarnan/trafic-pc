# Retire seulement ce que l'installation a ajouté pour cet outil.
param([string]$UtilisateurSid)
$ici = Split-Path -Parent $MyInvocation.MyCommand.Path
$marque = Join-Path $ici '.sysmon-installe'
if (Test-Path $marque) {
  $service = Get-CimInstance Win32_Service -Filter "Name LIKE 'Sysmon%'" | Select-Object -First 1
  if ($service) { & $service.PathName.Trim('"') -u }
  if ((Get-WindowsOptionalFeature -Online -FeatureName Sysmon -ErrorAction SilentlyContinue).State -eq 'Enabled') {
    Disable-WindowsOptionalFeature -Online -FeatureName Sysmon -NoRestart | Out-Null
  }
  Remove-Item $marque
}
$marque = Join-Path $ici '.groupe-ajoute'
if ((Test-Path $marque) -and $UtilisateurSid) {
  Remove-LocalGroupMember -Group (Get-LocalGroup -SID 'S-1-5-32-573') -Member $UtilisateurSid -ErrorAction SilentlyContinue
  Remove-Item $marque
}
Write-Host 'Terminé. Wireshark, Npcap et Python se retirent dans Paramètres, Applications.'
Write-Host 'L''historique est dans %USERPROFILE%\.trafic-pc : supprime ce dossier pour l''effacer.'
Read-Host 'Appuie sur Entrée pour fermer'
