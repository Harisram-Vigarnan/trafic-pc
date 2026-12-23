"""Les cinq alertes. Ce sont elles qui jugent, jamais l'IA."""
import ipaddress
import json
import re
import statistics
import urllib.request

from .connus import APPS, LOCAL

APPRENTISSAGE = 24 * 3600   # pendant le premier jour, « jamais vu » ne veut rien dire
JOUR = 86400
DOSSIERS = re.compile(r"\\users\\public\\|\\(temp|tmp)\\|\\downloads\\|\\\$recycle\.bin\\|\\perflogs\\", re.I)
# Python lance n'importe quel script : il reste surveillé comme un programme inconnu.
APPS_CONNUES = {n for n, _ in APPS.values()} - {"Python"}
LISTES = ("https://www.spamhaus.org/drop/drop_v4.json", "https://www.spamhaus.org/drop/drop_v6.json")


def dossier_inhabituel(chemin):
    return bool(DOSSIERS.search(chemin or ""))


def est_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def rythme(temps):
    """Intervalle en secondes si les envois sont réguliers, sinon None."""
    if len(temps) < 12:
        return None
    ecarts = [b - a for a, b in zip(temps, temps[1:])]
    m = statistics.median(ecarts)
    if not 15 <= m <= 3600:
        return None
    proches = sum(abs(e - m) <= max(2, 0.1 * m) for e in ecarts) / len(ecarts)
    return m if proches >= 0.8 else None


class ListeNoire:
    """Spamhaus DROP : réseaux tenus par des groupes criminels. La comparaison se fait sur le PC."""

    def __init__(self, fichier):
        self.fichier = fichier
        self.reseaux = {}
        if fichier.exists():
            self.charger(fichier.read_text("utf-8"))

    def charger(self, texte):
        r = {}
        for ligne in texte.splitlines():
            try:
                cidr = json.loads(ligne).get("cidr")
                n = ipaddress.ip_network(cidr) if cidr else None
            except (ValueError, AttributeError):
                continue
            if n:
                r.setdefault((n.version, n.prefixlen), set()).add(int(n.network_address))
        self.reseaux = r

    def telecharger(self):
        textes = []
        for url in LISTES:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "trafic-pc"}), timeout=30) as f:
                textes.append(f.read(5_000_000).decode("utf-8"))
        texte = "\n".join(textes)
        self.charger(texte)
        self.fichier.write_text(texte, "utf-8")

    def contient(self, ip):
        a = ipaddress.ip_address(ip)
        n, bits = int(a), a.max_prefixlen
        return any(v == a.version and (n >> (bits - l) << (bits - l)) in s for (v, l), s in self.reseaux.items())


class Regles:
    def __init__(self, base, liste, prevenir=lambda app, regle: None):
        self.base, self.liste, self.prevenir = base, liste, prevenir

    def alerter(self, regle, app, service, t, **faits):
        if self.base.x("INSERT OR IGNORE INTO alertes(t,regle,app,service,faits) VALUES(?,?,?,?,?)",
                       t, regle, app, service, json.dumps(faits, ensure_ascii=False)):
            self.prevenir(app, regle)

    def mot_de_passe(self, app, service, t):
        self.alerter("clair", app, service, t)

    def verifier(self, t):
        appris = t - float(self.base.lire("installe")) > APPRENTISSAGE
        for p in self.base.q("SELECT * FROM paires WHERE fin>? AND service<>?", t - 3600, LOCAL):
            app, service, chemin = p["app"], p["service"], p["chemin"]
            douteux = dossier_inhabituel(chemin)
            nouveau = appris and t - p["debut"] < JOUR
            if self.liste.contient(p["ip"]):
                self.alerter("liste", app, service, t)
            if douteux:
                self.alerter("dossier", app, service, t)
            if nouveau:
                envoye = self.base.q("SELECT SUM(envoye) FROM usage WHERE app=? AND service=? AND heure>?",
                                     app, service, t - 2 * 3600)[0][0] or 0
                if envoye > 200_000_000:
                    self.alerter("envoi", app, service, t, mo=round(envoye / 1e6))
            if douteux or (app not in APPS_CONNUES and (est_ip(service) or nouveau)):
                temps = [r[0] for r in self.base.q(
                    "SELECT t FROM contacts WHERE app=? AND service=? AND t>? ORDER BY t", app, service, t - JOUR)]
                m = rythme(temps[-60:])
                if m:
                    self.alerter("rythme", app, service, t, secondes=round(m))


GRAVITE = ["liste", "clair", "rythme", "envoi", "dossier"]
TITRES = {
    "rythme": "envoie des données à intervalle régulier",
    "liste": "a contacté une adresse connue pour être malveillante",
    "envoi": "a envoyé beaucoup de données vers un nouveau service",
    "clair": "a envoyé un mot de passe sans le protéger",
    "dossier": "se lance depuis un dossier inhabituel et va sur internet",
}


def raconter(a):
    """(phrase courte, conseil, explication à ouvrir) pour une alerte."""
    f, app = json.loads(a["faits"]), a["app"]
    s = "une adresse inconnue" if est_ip(a["service"]) else a["service"]
    inconnu = "Tu ne le connais pas ? Lance une analyse antivirus."
    return {
        "rythme": (f"« {app} » contacte {s} toutes les {f.get('secondes')} secondes.", inconnu,
                   "Un logiciel espion se comporte souvent ainsi, une mise à jour mal faite aussi."),
        "liste": (f"« {app} » a contacté une adresse connue pour être malveillante.", "Coupe le Wi-Fi et lance une analyse antivirus.",
                  "L’adresse figure sur la liste Spamhaus DROP, qui recense des réseaux criminels."),
        "envoi": (f"« {app} » a envoyé {f.get('mo')} Mo vers {s}.", "Ce n’est pas toi ? Ferme ce programme.",
                  "Il ne contactait pas ce service avant aujourd’hui."),
        "clair": (f"« {app} » a envoyé un mot de passe sans le protéger.", "Change ce mot de passe.",
                  "Quelqu’un sur le même Wi-Fi a pu le lire."),
        "dossier": (f"« {app} » se lance depuis un dossier inhabituel.", inconnu,
                    "Un logiciel sérieux s’installe rarement dans un dossier temporaire, public ou de téléchargement."),
    }[a["regle"]]
