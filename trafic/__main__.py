import getpass
import os
import shutil
import sys
import tempfile
import threading
import time
import webbrowser
from pathlib import Path

from . import VERSION

# Pas AppData : avec le Python du Microsoft Store, Windows y redirige les fichiers et Wireshark ne les trouve plus.
# Pas Documents non plus : OneDrive pourrait les envoyer en ligne.
DOSSIER = Path.home() / ".trafic-pc"
PORT = 8765
AIDE = "Commandes : (rien) lancer, demo, cle, oublier-cle, etat"


def ouvrir(m):
    """Ouvre le tableau de bord sur le port habituel, ou sur un voisin si un autre programme l'occupe."""
    from .serveur import creer
    for port in [PORT] * 5 + list(range(PORT + 1, PORT + 10)):
        try:
            return creer(m, port)[0]
        except OSError:
            time.sleep(1 if port == PORT else 0)
    sys.exit("Aucun port libre pour le tableau de bord. Redémarre le PC.")


def remplacer():
    from .instance import remplacer_anciennes
    nombre, tout = remplacer_anciennes()
    if nombre:
        print("Une ancienne copie de l’outil était ouverte. Elle est fermée." if tout else
              "Une ancienne copie de l’outil refuse de se fermer. Redémarre le PC si le tableau de bord semble bloqué.")


def servir(m, boucles):
    serveur = ouvrir(m)
    adresse = f"http://127.0.0.1:{serveur.server_port}"
    fils = [threading.Thread(target=b, daemon=True) for b in boucles]
    for f in fils:
        f.start()
    print(f"Version {VERSION}. Tableau de bord : {adresse}\nFerme cette fenêtre ou appuie sur Ctrl+C pour arrêter.")
    webbrowser.open(adresse)
    try:
        serveur.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        m.fin.set()
        for f in fils:
            f.join(8)


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    commande = sys.argv[1] if len(sys.argv) > 1 else ""
    if os.environ.get("LOCALAPPDATA"):  # dossier des premières versions, où la capture ne pouvait pas marcher
        shutil.rmtree(Path(os.environ["LOCALAPPDATA"]) / "TraficPC", ignore_errors=True)
    if commande in ("", "demo"):
        remplacer()
    if commande == "":
        from .base import Base
        from .moteur import Moteur
        from .notification import prevenir
        m = Moteur(Base(str(DOSSIER / "trafic.db")), DOSSIER, prevenir=prevenir)
        servir(m, [m.boucle, m.boucle_lente])
    elif commande == "demo":
        from .demo import moteur
        with tempfile.TemporaryDirectory() as d:
            servir(moteur(Path(d)), [])
    elif commande == "cle":
        from .ia import enregistrer_cle
        cle = getpass.getpass("Colle ta clé d’API Anthropic (rien ne s’affiche, c’est normal) : ").strip()
        if not cle.startswith("sk-ant-"):
            sys.exit("Cette clé n’a pas le bon format. Rien n’a été enregistré.")
        enregistrer_cle(cle)
        print("Clé enregistrée dans le Gestionnaire d’identification de Windows.")
    elif commande == "oublier-cle":
        from .ia import supprimer_cle
        supprimer_cle()
        print("Clé effacée de ce PC. Pense aussi à la révoquer sur platform.claude.com.")
    elif commande == "etat":
        from . import capture, instance
        from .identite import Identite
        print("Version :", VERSION)
        print("Copies de l’outil ouvertes :", len(instance.autres(instance.est_outil)))
        for nom in ("dumpcap", "tshark"):
            try:
                print(f"{nom} : {capture.outil(nom)}")
            except capture.ErreurCapture as e:
                print(f"{nom} : {e}")
        try:
            print("Carte réseau :", capture.carte_active())
        except capture.ErreurCapture as e:
            print("Carte réseau :", e)
        i = Identite()
        i.relever_sysmon()
        print("Sysmon :", i.sysmon)
        print("Python :", sys.executable, "|", getattr(sys, "_base_executable", ""))
        print("Dossier :", DOSSIER)
        if sys.platform == "win32":
            import winreg
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\npcap\Parameters") as k:
                    print("Npcap réservé aux administrateurs :", "oui" if winreg.QueryValueEx(k, "AdminOnly")[0] else "non")
            except OSError:
                print("Npcap réservé aux administrateurs : inconnu")
        print("Essai de capture...")
        c = capture.Capture(DOSSIER / "essai" / "captures")
        try:
            c.demarrer()
            print("Capture : OK, sur", c.carte)
            if c.avertissement:
                print(c.avertissement)
            time.sleep(8)
            c.proc.terminate()
            c.proc.wait(5)
            lus = [p for f in c.finis() for p in capture.resumer(c.tshark, f, capture.ips_locales(), c.programmes)]
            print("Lecture :", len(lus), "paquets, dont", sum(1 for p in lus if p["programme"]), "avec le nom du programme")
        except (capture.ErreurCapture, OSError) as e:
            print("Capture :", e)
        finally:
            c.arreter()
    else:
        sys.exit(AIDE)


main()
