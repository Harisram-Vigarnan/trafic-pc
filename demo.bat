@echo off
chcp 65001 >nul
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe (
  echo Preparation, une seule fois...
  py -3 -m venv .venv || goto erreur
  .venv\Scripts\python -m pip install --disable-pip-version-check --no-cache-dir -r requirements.txt || goto erreur
)
.venv\Scripts\python -m trafic demo
pause
exit /b
:erreur
echo La preparation a echoue. Supprime le dossier .venv et reessaie.
pause
