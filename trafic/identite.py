"""Relie chaque connexion à un programme, avec Sysmon puis, à défaut, la table des connexions de Windows."""
import ipaddress
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

import psutil

JOURNAL = "Microsoft-Windows-Sysmon/Operational"
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
SANS_FENETRE = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def ip_norm(ip):
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return ""
    return str(getattr(a, "ipv4_mapped", None) or a)


_LAN = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
                                          "169.254.0.0/16", "fc00::/7", "fe80::/10")]


def est_lan(ip):
    """Vrai pour une adresse du réseau local, qui ne mène pas à internet."""
    a = ipaddress.ip_address(ip)
    return any(a in n for n in _LAN if n.version == a.version)


def decoder(octets):
    """wevtutil /uni:true répond en UTF-16, avec ou sans marque d'ordre."""
    if octets[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return octets.decode("utf-16", "replace")
    return octets.decode("utf-16-le" if octets[1:2] == b"\0" else "utf-8", "replace")


def lire_evenements(texte):
    """Transforme la sortie XML de wevtutil en liste (numéro, id, champs)."""
    texte = texte.strip().lstrip("\ufeff")
    if not texte:
        return []
    sortie = []
    for e in ET.fromstring(f"<r>{texte}</r>").iter(NS + "Event"):
        s = e.find(NS + "System")
        champs = {d.get("Name"): d.text or "" for d in e.iter(NS + "Data")}
        sortie.append((int(s.find(NS + "EventRecordID").text), int(s.find(NS + "EventID").text), champs))
    return sortie


class Identite:
    def __init__(self):
        self.flux = {}      # (proto, port local, ip distante, port distant) -> (chemin, heure)
        self.ports = {}     # (proto, port local) -> (chemin, heure)
        self.noms = {}      # ip -> nom de site
        self.dernier = None
        self.sysmon = "inactif"

    def nommer(self, ip, nom):
        ip, nom = ip_norm(ip), nom.strip(".").lower()
        if ip and nom:
            self.noms.pop(ip, None)
            self.noms[ip] = nom
            while len(self.noms) > 20000:
                self.noms.pop(next(iter(self.noms)))

    def ajouter(self, proto, ip_a, port_a, ip_b, port_b, chemin):
        # Sysmon peut noter la connexion dans les deux sens : on garde les deux.
        t = time.time()
        a, b = ip_norm(ip_a), ip_norm(ip_b)
        self.flux[(proto, int(port_a), b, int(port_b))] = (chemin, t)
        self.flux[(proto, int(port_b), a, int(port_a))] = (chemin, t)

    def evenement(self, id_, c):
        if id_ == 3 and c.get("SourcePort") and c.get("DestinationPort"):
            image = c.get("Image", "")
            if image and "unknown process" not in image:
                self.ajouter(c.get("Protocol", "tcp"), c.get("SourceIp", ""), c["SourcePort"],
                             c.get("DestinationIp", ""), c["DestinationPort"], image)
        elif id_ == 22:
            for r in c.get("QueryResults", "").split(";"):
                self.nommer(r.strip(), c.get("QueryName", ""))

    def _wevtutil(self, *options):
        return subprocess.run(["wevtutil", "qe", JOURNAL, "/f:xml", "/uni:true", *options],
                              capture_output=True, timeout=30, creationflags=SANS_FENETRE)

    def relever_sysmon(self):
        if sys.platform != "win32":
            return
        try:
            if self.dernier is None:
                r = self._wevtutil("/c:1", "/rd:true")
                ev = lire_evenements(decoder(r.stdout)) if r.returncode == 0 else []
                self.dernier = ev[0][0] if ev else (0 if r.returncode == 0 else None)
            else:
                filtre = f"*[System[(EventID=3 or EventID=22) and (EventRecordID>{self.dernier})]]"
                r = self._wevtutil(f"/q:{filtre}", "/c:5000")
                for n, id_, champs in lire_evenements(decoder(r.stdout)) if r.returncode == 0 else []:
                    self.dernier = max(self.dernier, n)
                    self.evenement(id_, champs)
            self.sysmon = "actif" if r.returncode == 0 else "inaccessible"
        except (OSError, subprocess.TimeoutExpired, ET.ParseError):
            self.sysmon = "inaccessible"

    def relever_table(self):
        """Photo des connexions ouvertes, utile si Sysmon manque ou démarre après elles."""
        chemins, t = {}, time.time()
        try:
            liste = psutil.net_connections("inet")
        except psutil.AccessDenied:
            return
        for c in liste:
            if not c.pid or not c.laddr:
                continue
            if c.pid not in chemins:
                try:
                    p = psutil.Process(c.pid)
                    try:
                        chemins[c.pid] = p.exe() or p.name()
                    except psutil.AccessDenied:
                        chemins[c.pid] = p.name()
                except psutil.Error:
                    chemins[c.pid] = ""
            chemin = chemins[c.pid]
            if not chemin:
                continue
            proto = "tcp" if c.type == 1 else "udp"
            if c.raddr:
                self.flux.setdefault((proto, c.laddr.port, ip_norm(c.raddr.ip), c.raddr.port), (chemin, t))
            elif proto == "udp":
                self.ports[(proto, c.laddr.port)] = (chemin, t)

    def chemin(self, proto, port_local, ip, port):
        v = self.flux.get((proto, port_local, ip, port)) or self.ports.get((proto, port_local))
        return v[0] if v else ""

    def oublier(self, age=6 * 3600):
        limite = time.time() - age
        for d in (self.flux, self.ports):
            for k in [k for k, v in list(d.items()) if v[1] < limite]:
                d.pop(k, None)
