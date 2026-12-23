"""Capture par petits fichiers : dumpcap écrit, tshark résume, puis le fichier est effacé."""
import ipaddress
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path

import psutil

from . import instance
from .identite import SANS_FENETRE, est_lan, ip_norm

CHAMPS = ["frame.time_epoch", "frame.len", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
          "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport", "tcp.len",
          "tls.handshake.extensions_server_name", "dns.qry.name", "dns.a", "dns.aaaa",
          "http.authorization", "ftp.request.command"]
SEPARATEUR = "\x1f"


class ErreurCapture(Exception):
    pass


def expliquer(erreur):
    """Phrase claire, suivie du vrai message de dumpcap."""
    e = erreur.lower()
    if "permission" in e or "access is denied" in e:
        cause = "Windows refuse la capture. Réinstalle Npcap sans la restriction aux administrateurs."
    elif "could not be opened" in e or "could not be written" in e:
        cause = "Le dossier de capture n’est pas accessible à Wireshark."
    elif "no such device" in e or "no device named" in e or "not up" in e:
        cause = "La carte réseau n’est pas disponible."
    else:
        cause = "La capture s’est arrêtée."
    utiles = [l.strip() for l in erreur.splitlines() if l.strip() and not l.startswith(("Capturing on", "File:", "Packets"))]
    return f"{cause} Message de Wireshark : {' '.join(utiles)[:300] or 'aucun'}"


def outil(nom):
    p = shutil.which(nom)
    if not p and sys.platform == "win32":
        q = Path(r"C:\Program Files\Wireshark") / f"{nom}.exe"
        p = str(q) if q.exists() else None
    if not p:
        raise ErreurCapture("Wireshark n’est pas installé.")
    return p


def ips_locales():
    return {ip_norm(a.address) for l in psutil.net_if_addrs().values() for a in l
            if a.family in (socket.AF_INET, socket.AF_INET6)}


def carte_active():
    """Nom de la carte qui mène à internet. Aucun paquet n'est envoyé."""
    ip = ""
    for famille, cible in ((socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")):
        with socket.socket(famille, socket.SOCK_DGRAM) as s:
            try:
                s.connect((cible, 9))
                ip = ip_norm(s.getsockname()[0])
                break
            except OSError:
                continue
    for nom, adresses in psutil.net_if_addrs().items():
        if ip and any(ip_norm(a.address) == ip for a in adresses if a.family in (socket.AF_INET, socket.AF_INET6)):
            return nom
    raise ErreurCapture("Aucune connexion à internet trouvée.")


def carte_de_secours(sauf):
    """La carte physique la plus active, en dehors de celle donnée."""
    etats, volumes = psutil.net_if_stats(), psutil.net_io_counters(pernic=True)
    choix = [n for n, l in psutil.net_if_addrs().items() if n != sauf and n in etats and etats[n].isup and n in volumes
             and any(a.family == socket.AF_INET and not a.address.startswith(("127.", "169.254.")) for a in l)]
    return max(choix, key=lambda n: volumes[n].bytes_recv, default=None)


def identifiant_carte(nom, liste):
    """Retrouve l'identifiant dumpcap (\\Device\\NPF_...) d'une carte Windows."""
    for ligne in liste.splitlines():
        m = re.match(r"\d+\. (\S+)(?: \((.*)\))?", ligne)
        if m and nom in (m[1], m[2]):
            return m[1]
    raise ErreurCapture(f"La carte réseau « {nom} » n’est pas visible par Wireshark. Vérifie que Npcap est installé.")


def instant(texte):
    """Secondes depuis 1970. Selon la version, tshark écrit un nombre ou une date ISO."""
    try:
        return float(texte)
    except ValueError:
        # Python n'accepte que six chiffres après la virgule.
        return datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", texte.replace("Z", "+00:00"))).timestamp()


def lire_ligne(ligne, locales):
    """Un paquet résumé, ou None s'il ne nous concerne pas. Les mots de passe ne sont jamais gardés."""
    v = ligne.rstrip("\r\n").split(SEPARATEUR)
    if len(v) not in (len(CHAMPS), len(CHAMPS) + 1):
        return None
    un = lambda i: v[i].split(",")[0]
    src, dst = ip_norm(un(2) or un(4)), ip_norm(un(3) or un(5))
    if not src or not dst:
        return None
    sortant = src in locales or (dst not in locales and est_lan(src))
    if not sortant and dst not in locales and not est_lan(dst):
        return None
    distante = ipaddress.ip_address(dst if sortant else src)
    if distante.is_multicast or distante.is_loopback or distante.is_unspecified or str(distante) == "255.255.255.255":
        return None
    proto = "tcp" if v[6] else "udp" if v[8] else ""
    if not proto:
        return None
    ps, pd = int(un(6) or un(8)), int(un(7) or un(9))
    return {
        "t": instant(v[0]), "taille": int(v[1]), "sortant": sortant, "proto": proto, "ip": str(distante),
        "port_local": ps if sortant else pd, "port": pd if sortant else ps,
        "charge": proto == "udp" or int(un(10) or 0) > 1,
        "sni": un(11).lower(), "dns": un(12).lower(),
        "adresses": [a for a in (v[13] + "," + v[14]).split(",") if a] if v[12] else [],
        "programme": v[-1].split(",")[0] if len(v) > len(CHAMPS) else "",
        "clair": v[15].lower().startswith("basic") or "PASS" in v[16].upper().split(","),
    }


def connait_programmes(tshark):
    """Depuis la version 5, Wireshark note lui-même le programme derrière chaque paquet."""
    r = subprocess.run([tshark, "--version"], capture_output=True, text=True, encoding="utf-8", errors="replace",
                       stdin=subprocess.DEVNULL, creationflags=SANS_FENETRE)
    m = re.search(r"\b(\d+)\.\d+\.\d+", r.stdout)
    return bool(m) and int(m[1]) >= 5


def resumer(tshark, fichier, locales, programmes=False):
    # -n : aucune question DNS envoyée par l'outil lui-même.
    cmd = [tshark, "-n", "-r", str(fichier), "-T", "fields", "-E", f"separator={SEPARATEUR}", "-E", "occurrence=a"]
    for c in CHAMPS + (["frame.process.name"] if programmes else []):
        cmd += ["-e", c]
    lignes = 0
    with tempfile.TemporaryFile() as sortie:
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=sortie, text=True,
                             encoding="utf-8", errors="replace", creationflags=SANS_FENETRE)
        with p.stdout:
            for ligne in p.stdout:
                lignes += 1
                r = lire_ligne(ligne, locales)
                if r:
                    yield r
        if p.wait() and not lignes:
            sortie.seek(0)
            erreur = sortie.read().decode("utf-8", "replace")
            if not programmes:
                raise ErreurCapture("Wireshark n’arrive pas à lire la capture. Message de Wireshark : " + " ".join(erreur.split())[:300])
            print("Lecture sans le nom des programmes :", erreur)
            yield from resumer(tshark, fichier, locales)


class Capture:
    """Au plus 15 fichiers de 20 Mo, renouvelés toutes les 15 secondes."""

    def __init__(self, dossier):
        self.dossier = Path(dossier)
        self.proc = None
        self.carte = self.voulue = self.muette = None
        self.avertissement, self.vides, self.repere = "", 0, 0
        self.programmes = False
        self.sortie = self.dossier.with_name("dumpcap.log")

    def demarrer(self):
        """Capture sur la carte qui mène à internet (celle du VPN s'il est actif), sinon sur la carte physique."""
        self.tshark = outil("tshark")
        self.programmes = connait_programmes(self.tshark)
        self.dossier.mkdir(parents=True, exist_ok=True)
        self.voulue, self.avertissement, self.vides = carte_active(), "", 0
        secours = carte_de_secours(self.voulue)
        premiere = None
        for carte in [self.voulue, secours]:
            if not carte or (carte == self.muette and secours):
                continue
            try:
                self._lancer(carte)
            except ErreurCapture as e:
                premiere = premiere or e
                continue
            if carte != self.voulue:
                self.avertissement = (f"Wireshark ne peut pas lire la carte « {self.voulue} », sans doute un VPN. "
                                      f"Par « {carte} », on ne voit que son tunnel chiffré : coupe le VPN pour voir le détail.")
            return
        raise premiere

    def _lancer(self, carte):
        dumpcap = outil("dumpcap")
        self._vider()
        liste = subprocess.run([dumpcap, "-D"], capture_output=True, text=True, encoding="utf-8",
                               errors="replace", stdin=subprocess.DEVNULL, creationflags=SANS_FENETRE).stdout
        with self.sortie.open("wb") as sortie:
            self.proc = subprocess.Popen(
                [dumpcap, "-q", "-p", "-i", identifiant_carte(carte, liste), "-b", "duration:15", "-b", "filesize:20000",
                 "-b", "files:15", "-w", str(self.dossier / "trafic.pcapng")],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=sortie, creationflags=SANS_FENETRE)
        instance.lier(self.proc)
        self.carte = carte
        time.sleep(2)
        self.verifier()

    def compter(self, paquets):
        """Certaines cartes VPN s'ouvrent sans rien montrer : après une minute vide, on change de carte."""
        secours = carte_de_secours(self.voulue)
        recus = psutil.net_io_counters(pernic=True)[secours].bytes_recv if secours else 0
        if paquets or not self.vides:
            self.repere = recus
        self.vides = 0 if paquets else self.vides + 1
        # L'autre carte doit vraiment travailler, sinon c'est juste le PC qui est au repos.
        if self.vides >= 4 and self.carte == self.voulue and recus - self.repere > 100_000:
            self.muette = self.voulue
            self.arreter()

    def verifier(self):
        """Si dumpcap s'est arrêté tout seul, dit pourquoi."""
        if self.proc is not None and self.proc.poll() is not None:
            erreur = self.sortie.read_text("utf-8", "replace") if self.sortie.exists() else ""
            print("dumpcap s'est arrêté, code", self.proc.returncode, "\n" + erreur)
            self.proc = None
            raise ErreurCapture(expliquer(erreur))

    def vivante(self):
        return self.proc is not None and self.proc.poll() is None

    def finis(self):
        """Fichiers terminés, du plus ancien au plus récent. Le dernier est encore en cours d'écriture."""
        fichiers = sorted(self.dossier.glob("trafic_*.pcapng"), key=lambda f: f.name.split("_")[-1] + f.name)
        return fichiers[:-1] if self.vivante() else fichiers

    def arreter(self):
        if self.vivante():
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.proc = None
        self._vider()

    def _vider(self):
        for f in self.dossier.glob("trafic_*.pcapng"):
            try:
                f.unlink(missing_ok=True)
            except PermissionError:
                pass
