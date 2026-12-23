@echo off
rem Demande les droits d'administrateur, puis lance desinstaller.ps1 pour le compte actuel.
powershell -NoProfile -ExecutionPolicy Bypass -Command "$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value; Start-Process powershell -Verb RunAs -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -File \"%~dp0desinstaller.ps1\" -UtilisateurSid ' + $sid)"
