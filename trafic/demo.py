"""Journée fictive, pour essayer le tableau de bord sans rien capturer ni envoyer."""
import time

from .base import Base
from .ia import IA
from .moteur import Moteur, minuit

W, P = r"C:\Windows\System32\svchost.exe", r"C:\Program Files"
CHROME = P + r"\Google\Chrome\Application\chrome.exe"
# chemin, site, ip, Mo reçus, Mo envoyés
JOURNEE = [
    (CHROME, "rr1.googlevideo.com", "198.51.100.1", 1228, 12), (CHROME, "www.lemonde.fr", "198.51.100.2", 96, 4),
    (CHROME, "cours.ecole-demo.fr", "198.51.100.3", 78, 8), (CHROME, "www.doctolib.fr", "198.51.100.4", 9, 1),
    (CHROME, "static.openstreetmap.org", "198.51.100.9", 41, 1), (W, "download.windowsupdate.com", "198.51.100.5", 407, 3),
    (P + r"\Microsoft OneDrive\OneDrive.exe", "api.onedrive.live.com", "198.51.100.6", 28, 120),
    (r"C:\Users\demo\AppData\Roaming\Spotify\Spotify.exe", "audio.scdn.co", "198.51.100.7", 181, 1),
    (r"C:\Users\demo\AppData\Local\Discord\Discord.exe", "gateway.discord.gg", "198.51.100.8", 61, 33),
    (CHROME, "", "192.168.1.254", 2, 1),
]


def paquet(t, ip, taille, sortant, port_local, sni="", **k):
    return {"t": t, "taille": int(taille), "sortant": sortant, "proto": "tcp", "ip": ip, "port_local": port_local, "port": 443,
            "charge": True, "sni": sni, "dns": "", "adresses": [], "clair": False, **k}


def remplir(m, t):
    debut = max(minuit(t), t - 6 * 3600)
    pas = (t - debut) / 24
    paquets = []
    for i, (chemin, site, ip, recu, envoye) in enumerate(JOURNEE):
        m.identite.flux[("tcp", 50000 + i, ip, 443)] = (chemin, t)
        for j in range(24):
            poids = (1 + (j * 7 + i * 5) % 11) / sum(1 + (k * 7 + i * 5) % 11 for k in range(24))
            for sens, mo in ((False, recu), (True, envoye)):
                paquets.append(paquet(debut + j * pas + i, ip, mo * 1e6 * poids, sens, 50000 + i, site))
    m.identite.flux[("tcp", 51000, "203.0.113.47", 443)] = (r"C:\Users\Public\updater32.exe", t)
    n = min(200, int((t - debut) / 60))
    paquets += [paquet(t - 60 * k, "203.0.113.47", 16300, True, 51000) for k in range(n, 0, -1)]
    m.absorber(sorted(paquets, key=lambda p: p["t"]))
    m.regles.verifier(t)


def moteur(dossier):
    b = Base(":memory:")
    b.ecrire("installe", str(time.time() - 3 * 86400))
    ia = IA(b, cle=lambda: "demo", appel=lambda cle, envoi: "Réponse fictive, rien n’a été envoyé.")
    m = Moteur(b, dossier, ia)
    remplir(m, time.time())
    m.ok, m.message = True, "Démo, données fictives."
    return m
