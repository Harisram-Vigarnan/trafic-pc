# Installation pour Windows 11. À lancer avec installer.bat, qui demande les droits d'administrateur.
param([string]$UtilisateurSid)
$ErrorActionPreference = 'Stop'
$ici = Split-Path -Parent $MyInvocation.MyCommand.Path
$journal = 'Microsoft-Windows-Sysmon/Operational'
function Etape($t) { Write-Host "`n== $t" -ForegroundColor Cyan }
function Natif($quoi) { if ($LASTEXITCODE -ne 0) { throw "$quoi a échoué (code $LASTEXITCODE)." } }

try {
  $moi = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
  if (-not $moi.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Lance installer.bat, pas ce fichier directement.' }
  if (-not $UtilisateurSid) { $UtilisateurSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }

  Etape '1/4 Wireshark et Npcap'
  if ((Test-Path 'C:\Program Files\Wireshark\tshark.exe') -and (Get-Service npcap -ErrorAction SilentlyContinue)) { Write-Host 'Déjà installés.' }
  else {
    Write-Host 'La fenêtre de Wireshark va s''ouvrir. Garde les choix proposés et accepte l''installation de Npcap.'
    Write-Host 'Dans Npcap, laisse décochée la case « Restrict Npcap driver''s access to Administrators only ».'
    # nullsoft = l'installateur .exe, qui contient Npcap. Sans cette option, winget peut choisir le .msi.
    winget install --id WiresharkFoundation.Wireshark --exact --source winget --installer-type nullsoft --interactive --accept-source-agreements --accept-package-agreements
    # On juge sur le résultat : winget renvoie aussi un code d'erreur quand Wireshark est déjà à jour.
    if (-not (Test-Path 'C:\Program Files\Wireshark\tshark.exe') -or -not (Get-Service npcap -ErrorAction SilentlyContinue)) {
      Start-Process 'https://www.wireshark.org/download.html'
      throw 'Wireshark ou Npcap manque. Sur la page qui vient de s''ouvrir, télécharge « Windows x64 Installer », installe-le avec Npcap, puis relance installer.bat.'
    }
  }

  Etape '2/4 Sysmon'
  $config = Join-Path $ici 'sysmon.xml'
  $service = Get-Service -Name 'Sysmon*' -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($service) {
    $rep = Read-Host 'Sysmon est déjà installé. Remplacer sa configuration par celle de cet outil ? (o/n)'
    if ($rep -eq 'o') {
      $exe = ((Get-CimInstance Win32_Service -Filter "Name='$($service.Name)'").PathName).Trim('"')
      & $exe -c $config; Natif 'La configuration de Sysmon'
    }
  } else {
    $f = Get-WindowsOptionalFeature -Online -FeatureName Sysmon -ErrorAction SilentlyContinue
    if ($f) {
      Write-Host 'Activation du Sysmon intégré à Windows.'
      $r = Enable-WindowsOptionalFeature -Online -FeatureName Sysmon -NoRestart
      if ($r.RestartNeeded) { throw 'Windows doit redémarrer. Redémarre, puis relance installer.bat.' }
      $exe = Join-Path $env:SystemRoot 'System32\Sysmon.exe'
      if (-not (Test-Path $exe)) { $exe = (Get-Command sysmon.exe).Source }
    } else {
      Write-Host 'Cette version de Windows n''a pas Sysmon. Téléchargement depuis Microsoft.'
      $tmp = Join-Path $env:TEMP ('sysmon-' + [guid]::NewGuid())
      New-Item -ItemType Directory $tmp | Out-Null
      Invoke-WebRequest 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile "$tmp\Sysmon.zip" -UseBasicParsing
      Expand-Archive "$tmp\Sysmon.zip" $tmp
      $exe = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { "$tmp\Sysmon64a.exe" } else { "$tmp\Sysmon64.exe" }
    }
    # On n'exécute que du code signé par Microsoft.
    $s = Get-AuthenticodeSignature $exe
    if ($s.Status -ne 'Valid' -or $s.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { throw 'La signature de Sysmon n''est pas valide. Installation arrêtée.' }
    & $exe -accepteula -i $config; Natif 'L''installation de Sysmon'
    # La désinstallation ne retirera Sysmon que si c'est cet outil qui l'a installé.
    New-Item (Join-Path $ici '.sysmon-installe') -ItemType File -Force | Out-Null
    if ($tmp) { Remove-Item $tmp -Recurse -Force }
  }
  # Journal limité à 32 Mo pour ménager le disque.
  wevtutil sl $journal /ms:33554432; Natif 'Le réglage du journal'

  Etape '3/4 Droit de lire les journaux'
  # Évite de lancer l'outil en administrateur tous les jours.
  $groupe = Get-LocalGroup -SID 'S-1-5-32-573'
  if (-not (Get-LocalGroupMember -Group $groupe -ErrorAction SilentlyContinue | Where-Object { $_.SID.Value -eq $UtilisateurSid })) {
    Add-LocalGroupMember -Group $groupe -Member $UtilisateurSid
    New-Item (Join-Path $ici '.groupe-ajoute') -ItemType File -Force | Out-Null
  }
  $lecture = (wevtutil gl $journal) -match 'channelAccess'
  if ($lecture -notmatch 'S-1-5-32-573|;ER\)') { Write-Warning 'Le journal de Sysmon semble réservé aux administrateurs. Si « Sysmon : inaccessible » s''affiche, lis la partie Dépannage du guide.' }

  Etape '4/4 Python'
  if (-not (Get-Command py.exe -ErrorAction SilentlyContinue)) {
    winget install --id Python.Python.3.13 --exact --source winget --accept-source-agreements --accept-package-agreements
    Natif 'L''installation de Python'
  } else { Write-Host 'Déjà installé.' }

  Write-Host "`nC'est prêt. Redémarre le PC une fois, puis ouvre lancer.bat." -ForegroundColor Green
} catch {
  Write-Host "`nArrêt : $($_.Exception.Message)" -ForegroundColor Red
}
Read-Host 'Appuie sur Entrée pour fermer'
