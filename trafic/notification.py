"""Notification Windows. Les textes passent par des variables, jamais dans le code PowerShell."""
import os
import subprocess
import sys

from .identite import SANS_FENETRE
from .regles import TITRES

SCRIPT = r"""
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType=WindowsRuntime] | Out-Null
$x = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent('ToastText02')
$t = $x.GetElementsByTagName('text')
$t.Item(0).AppendChild($x.CreateTextNode($env:TRAFIC_TITRE)) | Out-Null
$t.Item(1).AppendChild($x.CreateTextNode($env:TRAFIC_TEXTE)) | Out-Null
$id = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($id).Show([Windows.UI.Notifications.ToastNotification]::new($x))
"""


def prevenir(app, regle):
    texte = f"« {app} » {TITRES[regle]}."
    print("ALERTE :", texte)
    if sys.platform == "win32":
        subprocess.Popen(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", SCRIPT],
                         env={**os.environ, "TRAFIC_TITRE": "Programme à vérifier", "TRAFIC_TEXTE": texte},
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=SANS_FENETRE)
