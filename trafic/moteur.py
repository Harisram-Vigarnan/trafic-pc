"""Assemble la capture, l'identification, les règles et l'IA."""
import threading
import time
import traceback
from datetime import datetime

from . import capture, regles
from .confidentialite import domaine_principal, sensible
from .connus import (INCONNUE, LOCAL, SERVICES, TEXTE_APP, TEXTE_SERVICE, app_affichee, service_affiche)
from .ia import IA
from .identite import Identite, est_lan

# Quand un navigateur cache le nom du site (ECH), il montre ce nom de façade.
FACADES = {"cloudflare-ech.com"}


def minuit(t):
    return datetime.fromtimestamp(t).replace(hour=0, minute=0, second=0, microsecond=0).timestamp()


class Moteur:
    def __init__(self, base, dossier, ia=None, prevenir=lambda app, regle: None):
        self.base = base
        self.dossier = dossier
        self.identite = Identite()
        self.capture = capture.Capture(dossier / "captures")
        self.liste = regles.ListeNoire(dossier / "liste-noire.jsonl")
        self.regles = regles.Regles(base, self.liste, prevenir)
        self.ia = ia or IA(base)
        self.noms = {}        # flux -> nom de site annoncé
        self.derniers = {}    # (app, service) -> heure du dernier envoi
        self.message = "Démarrage de la capture."
        self.ok = False
        self.fin = threading.Event()
        for (app,) in base.q("SELECT DISTINCT app FROM usage"):
            if app != INCONNUE and app_affichee(app) != app:
                base.renommer(app, app_affichee(app))

    # Paquets -> résumés
    def absorber(self, paquets):
        usage, paires, contacts, journal, clairs, sensibles = {}, {}, [], [], set(), set()
        for p in paquets:
            for a in p["adresses"]:
                self.identite.nommer(a, p["dns"])
            cle = (p["proto"], p["port_local"], p["ip"], p["port"])
            if p["sni"] and p["sni"] not in FACADES:
                self.noms[cle] = p["sni"]
            chemin = self.identite.chemin(*cle) or p.get("programme", "")
            app = app_affichee(chemin)
            if est_lan(p["ip"]):
                service = LOCAL
            else:
                hote = self.noms.get(cle) or self.identite.noms.get(p["ip"], "")
                service = (domaine_principal(hote) or hote) or p["ip"]
                # Le sous-domaine n'est pas gardé, mais s'il est sensible, le domaine entier reste sur le PC.
                if hote != service and sensible(hote):
                    sensibles.add(service)
            paire, t = (app, service), p["t"]
            u = usage.setdefault((int(t // 3600 * 3600), *paire), [0, 0])
            u[p["sortant"]] += p["taille"]
            v = paires.setdefault(paire, [chemin, p["ip"], p["port"], p["proto"], t, t])
            v[5] = t
            if p["sortant"] and p["charge"]:
                avant = self.derniers.get(paire, 0)
                if t - avant >= 10:
                    contacts.append((*paire, t))
                if t - avant >= 1800:
                    journal.append((t, *paire))
                self.derniers[paire] = t
            if p["clair"] and p["sortant"]:
                clairs.add((*paire, t))
        self.base.lot(
            [("INSERT INTO usage VALUES(?,?,?,?,?) ON CONFLICT DO UPDATE SET recu=recu+excluded.recu, envoye=envoye+excluded.envoye", (*k, *v)) for k, v in usage.items()]
            + [("""INSERT INTO paires VALUES(?,?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET chemin=CASE WHEN excluded.chemin<>'' THEN excluded.chemin ELSE chemin END,
                ip=excluded.ip, port=excluded.port, proto=excluded.proto, fin=excluded.fin""", (*k, *v)) for k, v in paires.items()]
            + [("INSERT INTO contacts VALUES(?,?,?)", c) for c in contacts]
            + [("INSERT INTO journal VALUES(?,?,?)", j) for j in journal]
            + [("INSERT OR REPLACE INTO ia_file SELECT ?,'','sensible' WHERE NOT EXISTS (SELECT 1 FROM ia_file WHERE domaine=? AND etat<>'attente')", (s, s)) for s in sensibles])
        for app, service, t in clairs:
            self.regles.mot_de_passe(app, service, t)
        if len(self.noms) > 50000:
            self.noms.clear()
        return len(usage)

    # Boucles
    def boucle(self):
        prochain_menage = prochaine_carte = 0
        while not self.fin.is_set():
            try:
                self.capture.verifier()
                if not self.capture.vivante():
                    self.capture.demarrer()
                t = time.time()
                self.identite.relever_sysmon()
                self.identite.relever_table()
                locales = capture.ips_locales()
                for f in self.capture.finis():
                    lus = self.absorber(capture.resumer(self.capture.tshark, f, locales, self.capture.programmes))
                    f.unlink(missing_ok=True)
                    self.capture.compter(lus)
                self.regles.verifier(t)
                self.ok = True
                self.message = self.capture.avertissement or ("" if self.identite.sysmon == "actif" or self.capture.programmes else "Sysmon est illisible : certains programmes resteront sans nom.")
                if t > prochaine_carte:
                    prochaine_carte = t + 60
                    if capture.carte_active() != self.capture.voulue:
                        self.capture.arreter()
                if t > prochain_menage:
                    prochain_menage = t + 3600
                    self.base.purger(t)
                    self.identite.oublier()
            except capture.ErreurCapture as e:
                self.ok, self.message = False, str(e)
                self.capture.arreter()
                self.fin.wait(15)
            except Exception:
                traceback.print_exc()
                self.ok, self.message = False, "Une erreur est survenue. Le détail est dans la fenêtre noire."
                self.fin.wait(15)
            self.fin.wait(5)
        self.capture.arreter()

    def boucle_lente(self):
        """Liste noire et IA, à part pour ne jamais bloquer la capture."""
        prochaine = 0
        while not self.fin.is_set():
            try:
                f = self.liste.fichier
                age = time.time() - f.stat().st_mtime if f.exists() else 1e9
                if age > 86400 and time.time() > prochaine:
                    prochaine = time.time() + 3 * 3600
                    self.liste.telecharger()
            except (OSError, ValueError):
                pass
            try:
                self.ia.tour()
            except Exception:
                traceback.print_exc()
            self.fin.wait(10)

    # Vue pour le tableau de bord
    def etat(self, t=None):
        t = t or time.time()
        debut = minuit(t)
        b = self.base
        ouvertes = [dict(a) for a in b.q("SELECT * FROM alertes WHERE classee=0 ORDER BY t DESC")]
        ouvertes.sort(key=lambda a: regles.GRAVITE.index(a["regle"]))
        classees = [dict(a) for a in b.q("SELECT * FROM alertes WHERE classee=1 ORDER BY t DESC LIMIT 20")]
        for a in ouvertes + classees:
            a["titre"] = regles.TITRES[a["regle"]]
            a["service"] = service_affiche(a["service"])
            a["texte"], a["conseil"], a["pourquoi"] = regles.raconter(a)
            p = b.q("SELECT p.* FROM paires p JOIN alertes x ON x.app=p.app AND x.service=p.service WHERE x.id=?", a["id"])
            a["detail"] = {"chemin": p[0]["chemin"], "ip": p[0]["ip"], "port": p[0]["port"], "proto": p[0]["proto"].upper(), "debut": p[0]["debut"]} if p else None
            del a["faits"]
        suspectes = {(a["app"], a["service"]) for a in ouvertes}
        flux = {}
        for r in b.q("SELECT app, service, SUM(recu) r, SUM(envoye) e FROM usage WHERE heure>=? GROUP BY app, service", debut):
            f = flux.setdefault((r["app"], service_affiche(r["service"])), [0, 0])
            f[0] += r["r"]
            f[1] += r["e"]
        ia = {r["domaine"]: r["texte"] for r in b.q("SELECT * FROM explications")}
        heures = [0] * 24
        for r in b.q("SELECT heure, SUM(recu+envoye) v FROM usage WHERE heure>=? GROUP BY heure", debut):
            heures[datetime.fromtimestamp(r["heure"]).hour] += r["v"]
        return {
            "maintenant": t, "ok": self.ok, "message": self.message,
            "apprentissage": t - float(b.lire("installe")) < regles.APPRENTISSAGE,
            "alertes": ouvertes, "classees": classees,
            "flux": [{"app": a, "service": s, "recu": v[0], "envoye": v[1], "suspect": (a, s) in suspectes}
                     for (a, s), v in sorted(flux.items(), key=lambda x: -sum(x[1]))],
            "heures": heures[:datetime.fromtimestamp(t).hour + 1],
            "journal": [{"t": r["t"], "app": r["app"], "service": service_affiche(r["service"])}
                        for r in b.q("SELECT * FROM journal WHERE t>=? ORDER BY t DESC LIMIT 7", debut)],
            "textes_app": TEXTE_APP,
            "textes_service": {**TEXTE_SERVICE, **ia}, "services_ia": list(ia),
            "ia": self.ia.etat(),
        }
