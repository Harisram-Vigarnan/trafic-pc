"""Décide ce qui a le droit de partir vers l'IA. Au moindre doute, rien ne part.

Un envoi contient exactement trois champs : application, domaine principal, ordre de grandeur du volume.
"""
import getpass
import json
import platform
import re
from pathlib import Path

import tldextract

from .connus import APPS, LOCAL
from .regles import est_ip

# Liste des extensions fournie avec la bibliothèque : aucun téléchargement.
_extraire = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
INTERNES = {"local", "lan", "home", "internal", "intranet", "corp", "localdomain", "arpa", "test", "invalid", "localhost", "example", "onion"}
_dossier = Path(__file__).parent / "donnees"
NOMS_SURS = {n for n, _ in APPS.values()}


def domaine_principal(hote):
    """mail.exemple.fr -> exemple.fr ; chaîne vide si ce n'est pas un domaine public."""
    r = _extraire(hote)
    return f"{r.domain}.{r.suffix}".lower() if r.domain and r.suffix else ""


def _charger():
    longs, courts, domaines = [], set(), set()
    for l in (_dossier / "sensibles.txt").read_text("utf-8").splitlines():
        l = l.split("#")[0].strip().lower()
        if "." in l:
            domaines.add(l)
        elif len(l) >= 5:
            longs.append(l)
        elif l:
            courts.add(l)
    return longs, courts, domaines


LONGS, COURTS, DOMAINES = _charger()


def ordre_de_grandeur(octets):
    for limite, texte in ((1e6, "moins de 1 Mo"), (1e7, "1 à 10 Mo"), (1e8, "10 à 100 Mo"), (1e9, "100 Mo à 1 Go")):
        if octets < limite:
            return texte
    return "plus de 1 Go"


def _identifiants():
    noms = {platform.node(), Path.home().name}
    try:
        noms.add(getpass.getuser())
    except (OSError, KeyError):
        pass
    morceaux = {m for n in noms for m in [n, *re.split(r"[\W_]+", n)]}
    return {m.lower() for m in morceaux if len(m) >= 4} - {"user", "root", "admin", "desktop", "laptop"}


IDENTIFIANTS = _identifiants()


def sensible(hote):
    mots = set(re.split(r"[.\-]", hote))
    return hote in DOMAINES or bool(mots & COURTS) or any(m in hote for m in LONGS)


def raison_de_garder(domaine):
    """Pourquoi ce domaine reste sur le PC, ou None s'il peut partir."""
    if domaine == LOCAL or est_ip(domaine):
        return "adresse sans nom public"
    if domaine.rsplit(".", 1)[-1] in INTERNES or domaine_principal(domaine) != domaine:
        return "nom interne"
    mots = set(re.split(r"[.\-]", domaine))
    if sensible(domaine):
        return "site sensible"
    if any(i in domaine for i in IDENTIFIANTS):
        return "contient ton nom"
    # Un long nom aléatoire peut identifier une personne ou un appareil.
    if any(len(m) > 24 or sum(c.isdigit() for c in m) >= 6 for m in mots):
        return "nom qui ressemble à un identifiant"
    return None


def preparer(app, domaine, octets):
    """Le texte exact à envoyer, ou None."""
    if raison_de_garder(domaine):
        return None
    # Seuls les noms d'applications très répandues partent : un nom de fichier maison peut être personnel.
    return json.dumps({"application": app if app in NOMS_SURS else "application non précisée",
                       "domaine": domaine, "volume": ordre_de_grandeur(octets)}, ensure_ascii=False)
