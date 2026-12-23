import json
import shutil
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.request
from types import SimpleNamespace

import pytest

from trafic import capture, confidentialite, demo, ia, identite, regles
from trafic.base import Base
from trafic.moteur import Moteur
from trafic.serveur import creer

T = 1_800_000_000.0
MOI = "192.168.1.20"
EXE = r"C:\Program Files\Google\Chrome\Application\chrome.exe"


@pytest.fixture
def m(tmp_path):
    b = Base(":memory:")
    b.ecrire("installe", str(T - 10 * 86400))
    recus = []
    x = Moteur(b, tmp_path, ia.IA(b, cle=lambda: "k", appel=lambda c, e: recus.append(e) or "Un service."),
               prevenir=lambda app, regle: x.prevenus.append((app, regle)))
    x.prevenus, x.recus = [], recus
    return x


def flux(m, chemin, ip, site="", t=T, n=1, pas=60, taille=1000, sortant=True, port=50000, **k):
    m.identite.flux[("tcp", port, ip, 443)] = (chemin, t)
    m.absorber([demo.paquet(t + i * pas, ip, taille, sortant, port, site, **k) for i in range(n)])


def regles_vues(m):
    return {r["regle"] for r in m.base.q("SELECT regle FROM alertes")}


# --- Confidentialité : ce qui ne doit jamais partir ---

@pytest.mark.parametrize("domaine", ["doctolib.fr", "bnpparibas.com", "ma-banque.fr", "impots.gouv.fr", "ameli.fr", "tinder.com",
                                     "box.lan", "srv.internal", "nas", "192.168.1.1", "203.0.113.4", "2001:db8::1", "Réseau local",
                                     "mail.exemple.fr", "a1b2c3d4e5f6a7b8.com", "caf.fr", "n26.com", "islam-france.fr"])
def test_reste_sur_le_pc(domaine):
    assert confidentialite.preparer("Chrome", domaine, 1) is None


def test_nom_de_la_personne_ou_du_pc(monkeypatch):
    monkeypatch.setattr(confidentialite, "IDENTIFIANTS", {"dupont"})
    assert confidentialite.preparer("Chrome", "blog-dupont.fr", 1) is None


def test_envoi_minimal():
    e = json.loads(confidentialite.preparer(r"projet_secret_dupont.exe", "lemonde.fr", 45_678_901))
    assert e == {"application": "application non précisée", "domaine": "lemonde.fr", "volume": "10 à 100 Mo"}


def test_sous_domaine_sensible_bloque_le_domaine(m):
    m.ia.regler(active=True)
    flux(m, EXE, "198.51.100.1", "exemple-asso.fr")
    m.ia.proposer()
    assert len(m.ia.etat()["attente"]) == 1
    flux(m, EXE, "198.51.100.1", "sante.exemple-asso.fr")
    m.ia.proposer()
    assert m.ia.etat()["attente"] == []
    assert m.ia.envoyer(["exemple-asso.fr"]) == 0 and m.recus == []


def test_ia_eteinte_par_defaut_puis_accord(m):
    flux(m, EXE, "198.51.100.1", "www.lemonde.fr")
    m.ia.tour()
    assert not m.ia.active and m.ia.envoyer(["lemonde.fr"]) == 0 and m.recus == []
    m.ia.regler(active=True)
    m.ia.regler(auto=True)
    assert not m.ia.auto  # pas d'automatique avant un premier envoi relu
    m.ia.tour()
    assert m.recus == []
    affiche = m.ia.etat()["attente"][0]["envoi"]
    flux(m, EXE, "198.51.100.1", "www.lemonde.fr", taille=int(5e8))  # le volume change après l'affichage
    m.ia.envoyer(["lemonde.fr"])
    assert m.recus == [affiche]
    m.ia.envoyer(["lemonde.fr"])
    m.ia.tour()
    assert m.recus == [affiche]  # jamais deux fois
    assert m.ia.etat()["journal"][0]["envoi"] == json.loads(affiche)
    assert m.etat(T + 60)["textes_service"]["lemonde.fr"] == "Un service."


def test_ia_panne_consignee(m):
    def panne(c, e):
        raise ConnectionError
    m.ia._appel = panne
    m.ia.regler(active=True)
    flux(m, EXE, "198.51.100.1", "lemonde.fr")
    m.ia.proposer()
    m.ia.envoyer(["lemonde.fr"])
    e = m.ia.etat()
    assert e["erreur"] and len(e["journal"]) == 1 and len(e["attente"]) == 1


def test_requete_reelle_ne_contient_rien_de_plus(monkeypatch):
    """Intercepte la vraie requête HTTP du SDK."""
    import anthropic
    import httpx2
    vues = []

    def reponse(req):
        vues.append(req)
        return httpx2.Response(200, json={"id": "m", "type": "message", "role": "assistant", "model": ia.MODELE, "stop_reason": "end_turn",
                                          "stop_sequence": None, "content": [{"type": "text", "text": "Un journal."}], "usage": {"input_tokens": 1, "output_tokens": 1}})
    vrai = anthropic.Anthropic
    monkeypatch.setattr(anthropic, "Anthropic", lambda **k: vrai(**k, http_client=anthropic.DefaultHttpxClient(transport=httpx2.MockTransport(reponse))))
    envoi = confidentialite.preparer("Chrome", "lemonde.fr", 10)
    assert ia.appeler("sk-ant-test", envoi) == "Un journal."
    corps = json.loads(vues[0].content)
    assert set(corps) == {"model", "max_tokens", "system", "messages", "output_config"}
    assert corps["system"] == ia.CONSIGNE and corps["messages"] == [{"role": "user", "content": envoi}]
    entetes = {k.lower() for k in vues[0].headers}
    assert not entetes & {"x-stainless-os", "x-stainless-arch", "x-stainless-runtime", "x-stainless-runtime-version"}


# --- Alertes ---

def test_envois_reguliers(m):
    flux(m, r"C:\Outils\maj.exe", "203.0.113.47", t=T, n=20)
    m.regles.verifier(T + 1200)
    assert regles_vues(m) == {"rythme"} and m.prevenus == [("maj.exe", "rythme")]
    m.regles.verifier(T + 1200)
    assert len(m.prevenus) == 1


def test_rythme_irregulier_ou_appli_connue(m):
    t = T
    for i in range(30):
        t += 20 + (i * 37) % 90
        flux(m, r"C:\Outils\maj.exe", "203.0.113.47", t=t)
    flux(m, r"C:\Users\x\AppData\Local\Discord\Discord.exe", "198.51.100.9", t=T, n=40, port=50001)
    m.regles.verifier(T + 2400)
    assert regles_vues(m) == set()


def test_liste_noire(m):
    m.liste.charger('{"cidr":"203.0.113.0/24","sblid":"SBL1"}\n{"type":"metadata","copyright":"x"}\npas du json')
    assert m.liste.contient("203.0.113.200") and not m.liste.contient("203.0.114.1") and not m.liste.contient("2001:db8::1")
    flux(m, EXE, "203.0.113.200", "exemple.fr")
    m.regles.verifier(T + 1)
    assert regles_vues(m) == {"liste"}


def test_gros_envoi_nouveau_mais_pas_le_premier_jour(m):
    flux(m, EXE, "198.51.100.5", "depot.fr", taille=3 * 10**8)
    m.base.ecrire("installe", str(T - 60))
    m.regles.verifier(T + 1)
    assert regles_vues(m) == set()
    m.base.ecrire("installe", str(T - 5 * 86400))
    m.regles.verifier(T + 1)
    assert regles_vues(m) == {"envoi"}


def test_dossier_et_classement(m):
    flux(m, r"C:\Users\x\Downloads\jeu.exe", "198.51.100.5", "exemple.fr")
    m.regles.verifier(T + 1)
    assert regles_vues(m) == {"dossier"}
    m.base.x("UPDATE alertes SET classee=1")
    m.regles.verifier(T + 2)
    assert m.etat(T + 3)["alertes"] == [] and len(m.prevenus) == 1


def test_mot_de_passe_jamais_garde(m):
    v = [""] * len(capture.CHAMPS)
    v[0], v[1], v[2], v[3], v[6], v[7], v[10], v[15] = str(T), "300", MOI, "198.51.100.5", "50000", "443", "200", "Basic c2VjcmV0OnNlY3JldA=="
    p = capture.lire_ligne(capture.SEPARATEUR.join(v), {MOI})
    assert p["clair"] is True and "c2Vj" not in repr(p)
    m.absorber([p])
    assert regles_vues(m) == {"clair"}
    assert not any("c2Vj" in l for l in m.base._c.iterdump())


# --- Identification ---

def test_sysmon():
    ns = 'xmlns="http://schemas.microsoft.com/win/2004/08/events/event"'
    ev = lambda n, i, d: f"<Event {ns}><System><EventID>{i}</EventID><EventRecordID>{n}</EventRecordID></System><EventData>" + "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in d.items()) + "</EventData></Event>"
    x = ev(7, 3, {"Image": EXE, "Protocol": "tcp", "SourceIp": MOI, "SourcePort": 50000, "DestinationIp": "2a00:1450:4007:0:0:0:0:200e", "DestinationPort": 443})
    x += ev(8, 22, {"QueryName": "www.exemple.fr", "QueryResults": "type:  5 cdn.net;::ffff:198.51.100.7;", "Image": EXE})
    i = identite.Identite()
    for n, id_, c in identite.lire_evenements(identite.decoder(("\ufeff" + x).encode("utf-16-le"))):
        i.evenement(id_, c)
    assert i.chemin("tcp", 50000, "2a00:1450:4007::200e", 443) == EXE
    assert i.noms == {"198.51.100.7": "www.exemple.fr"}


def test_instant():
    assert capture.instant("1800000000.5") == capture.instant("2027-01-15T08:00:00.500000000Z") == T + .5


def test_carte_windows():
    l = "1. \\Device\\NPF_{A} (Ethernet)\n2. \\Device\\NPF_{B} (Wi-Fi)\n"
    assert capture.identifiant_carte("Wi-Fi", l) == "\\Device\\NPF_{B}"
    with pytest.raises(capture.ErreurCapture):
        capture.identifiant_carte("VPN", l)


# --- Vrais paquets, lus par tshark ---

@pytest.mark.skipif(not shutil.which("tshark"), reason="tshark absent")
def test_vrais_paquets(tmp_path, m):
    s = pytest.importorskip("scapy.all")
    sortie = ssl.MemoryBIO()  # un vrai début de connexion TLS
    with pytest.raises(ssl.SSLWantReadError):
        ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), sortie, server_hostname="www.lemonde.fr").do_handshake()
    hello = sortie.read()
    e = lambda p, t: setattr(p, "time", t) or p
    pk = [
        e(s.Ether() / s.IP(src="192.168.1.1", dst=MOI) / s.UDP(sport=53, dport=5555) / s.DNS(qr=1, qd=s.DNSQR(qname="files.exemple.fr"), an=s.DNSRR(rrname="files.exemple.fr", rdata="198.51.100.8")), T),
        e(s.Ether() / s.IP(src=MOI, dst="198.51.100.7") / s.TCP(sport=50000, dport=443, flags="PA") / hello, T + 1),
        e(s.Ether() / s.IP(src="198.51.100.8", dst=MOI) / s.TCP(sport=443, dport=50001, flags="PA") / (b"x" * 900), T + 2),
        e(s.Ether() / s.IP(src=MOI, dst="198.51.100.9") / s.TCP(sport=50002, dport=80, flags="PA") / b"GET / HTTP/1.1\r\nHost: vieux.fr\r\nAuthorization: Basic c2VjcmV0OnNlY3JldA==\r\n\r\n", T + 3),
        e(s.Ether() / s.IP(src=MOI, dst="224.0.0.251") / s.UDP(sport=5353, dport=5353) / b"x", T + 4),
    ] + [e(s.Ether() / s.IP(src=MOI, dst="203.0.113.47") / s.TCP(sport=50003, dport=443, flags="PA", seq=i * 9 + 1) / b"battement", T + 60 * i) for i in range(1, 20)]
    s.wrpcap(str(tmp_path / "x.pcap"), pk)
    m.identite.flux[("tcp", 50003, "203.0.113.47", 443)] = (r"C:\Users\Public\updater32.exe", T)
    m.absorber(capture.resumer("tshark", tmp_path / "x.pcap", {MOI}))
    m.regles.verifier(T + 1200)
    services = {r[0] for r in m.base.q("SELECT service FROM usage")}
    assert services == {"Réseau local", "lemonde.fr", "exemple.fr", "198.51.100.9", "203.0.113.47"}
    assert regles_vues(m) == {"clair", "rythme", "dossier"}


# --- Serveur ---

def test_serveur_ferme_aux_autres(m):
    s, jeton = creer(m, 0)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    u = f"http://127.0.0.1:{s.server_port}"

    def aller(chemin, **entetes):
        corps = entetes.pop("corps", None)
        try:
            ouvrir = urllib.request.build_opener(urllib.request.ProxyHandler({})).open
            return ouvrir(urllib.request.Request(u + chemin, corps, entetes)).status
        except urllib.error.HTTPError as e:
            return e.code
    assert s.server_address[0] == "127.0.0.1"
    assert aller("/") == 200 and aller("/", Host="pirate.example") == 403
    assert aller("/api/etat") == 404 and aller("/api/etat", **{"X-Jeton": jeton}) == 200
    assert aller("/../base.py", **{"X-Jeton": jeton}) == 404
    assert aller("/api/ia", corps=b'{"active":true}') == 403 and not m.ia.active
    assert aller("/api/ia", corps=b'{"active":true}', **{"X-Jeton": jeton}) == 200 and m.ia.active
    assert aller("/api/alerte", corps=b"[]", **{"X-Jeton": jeton}) == 400
    s.shutdown()


@pytest.mark.skipif(not shutil.which("dumpcap"), reason="dumpcap absent")
def test_anneau_supporte_les_fichiers_effaces(tmp_path):
    p = subprocess.Popen(["dumpcap", "-q", "-i", "lo", "-b", "duration:1", "-b", "files:3", "-w", str(tmp_path / "trafic.pcapng")],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    c = capture.Capture(tmp_path)
    c.proc = p
    vus = 0
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    fin = time.time() + 8
    while time.time() < fin:
        s.sendto(b"x", ("127.0.0.1", 9))
        for f in c.finis():
            f.unlink()
            vus += 1
        time.sleep(.2)
    if p.poll() is not None:
        pytest.skip("capture non autorisée ici")
    assert vus >= 5
    c.arreter()
    assert list(tmp_path.glob("*.pcapng")) == []


def test_vraie_erreur_affichee(tmp_path):
    assert "administrateurs" in capture.expliquer('Capturing on \'Wi-Fi\'\ndumpcap: You do not have permission to capture on device "x".')
    assert "dossier" in capture.expliquer('dumpcap: The file to which the capture would be saved ("x") could not be opened: No such file or directory.')
    c = capture.Capture(tmp_path / "captures")
    c.sortie.write_text("dumpcap: panne étrange", "utf-8")
    c.proc = subprocess.Popen(["false"])
    c.proc.wait()
    with pytest.raises(capture.ErreurCapture, match="panne étrange"):
        c.verifier()
    c.verifier()  # une seule fois, puis on peut redémarrer


def test_programme_note_par_wireshark(m):
    v = [""] * len(capture.CHAMPS) + ["chrome.exe"]
    v[0], v[1], v[2], v[3], v[6], v[7], v[10], v[11] = str(T), "300", MOI, "198.51.100.5", "50000", "443", "200", "lemonde.fr"
    m.absorber([capture.lire_ligne(capture.SEPARATEUR.join(v), {MOI})])
    assert [tuple(r) for r in m.base.q("SELECT app, service FROM usage")] == [("Chrome", "lemonde.fr")]


@pytest.fixture
def cartes(tmp_path, monkeypatch):
    """Un VPN actif, avec le Wi-Fi en dessous."""
    monkeypatch.setattr(capture, "outil", lambda n: n)
    monkeypatch.setattr(capture, "connait_programmes", lambda t: True)
    monkeypatch.setattr(capture, "carte_active", lambda: "Carte VPN")
    monkeypatch.setattr(capture, "carte_de_secours", lambda sauf: "Wi-Fi" if sauf != "Wi-Fi" else None)
    return capture.Capture(tmp_path / "captures")


def test_vpn_illisible_passe_au_wifi(cartes, monkeypatch):
    def lancer(carte):
        if carte == "Carte VPN":
            raise capture.ErreurCapture("panne VPN")
        cartes.carte = carte
    monkeypatch.setattr(cartes, "_lancer", lancer)
    cartes.demarrer()
    assert cartes.carte == "Wi-Fi" and cartes.voulue == "Carte VPN" and "VPN" in cartes.avertissement


def test_vpn_lisible_ou_muet(cartes, monkeypatch):
    monkeypatch.setattr(cartes, "_lancer", lambda carte: setattr(cartes, "carte", carte))
    cartes.demarrer()
    assert cartes.carte == "Carte VPN" and cartes.avertissement == ""
    recus = [0]
    monkeypatch.setattr(capture.psutil, "net_io_counters", lambda pernic: {"Wi-Fi": SimpleNamespace(bytes_recv=recus[0])})
    for _ in range(6):  # PC au repos : on ne change pas de carte
        cartes.compter(0)
    assert cartes.muette is None
    recus[0] = 500_000
    cartes.compter(0)
    cartes.demarrer()
    assert cartes.carte == "Wi-Fi" and cartes.avertissement


def test_deux_cartes_en_panne_montre_la_premiere_erreur(cartes, monkeypatch):
    def lancer(carte):
        raise capture.ErreurCapture(carte)
    monkeypatch.setattr(cartes, "_lancer", lancer)
    with pytest.raises(capture.ErreurCapture, match="Carte VPN"):
        cartes.demarrer()


def test_reconnait_seulement_l_outil():
    from trafic.instance import est_capture, est_outil
    assert est_outil([r"C:\x\.venv\Scripts\python.exe", "-m", "trafic"]) and est_outil(["/usr/bin/python3.13", "-m", "trafic", "demo"])
    for autre in ([], ["python.exe", "-m", "trafic", "etat"], ["python.exe", "-m", "http.server"], ["notepad.exe", "-m", "trafic"]):
        assert not est_outil(autre)
    assert est_capture([r"C:\Program Files\Wireshark\dumpcap.exe", "-i", "1", "-w", r"C:\Users\x\.trafic-pc\captures\trafic.pcapng"])
    assert not est_capture(["dumpcap.exe", "-i", "1", "-w", r"C:\Users\x\cours\trafic.pcapng"])
    assert not est_capture(["dumpcap.exe", "-D"])


def test_port_deja_pris(m):
    serveur, _ = creer(m, 0)
    try:
        with pytest.raises(OSError):
            creer(m, serveur.server_port)
    finally:
        serveur.server_close()


def test_lecture_impossible_est_signalee(tmp_path):
    f = tmp_path / "x.pcapng"
    f.write_bytes(b"pas une capture")
    with pytest.raises(capture.ErreurCapture, match="Message de Wireshark"):
        list(capture.resumer("tshark", f, set()))
    with pytest.raises(capture.ErreurCapture):  # puis second essai sans le nom des programmes
        list(capture.resumer("tshark", f, set(), programmes=True))


def test_adresses_de_google_nommees_sans_requete():
    from trafic.connus import service_affiche
    assert service_affiche("173.194.0.1") == service_affiche("2a00:1450:4007::1") == "Google"
    assert service_affiche("104.18.2.3") == "Cloudflare"
    assert service_affiche("34.90.1.1") == "34.90.1.1"  # serveur loué à un client de Google : pas de nom rassurant
    assert service_affiche("203.0.113.9") == "203.0.113.9"


def test_ancien_nom_de_python_regroupe(tmp_path):
    b = Base(":memory:")
    for app, recu in (("python3.13.exe", 5), ("Python", 7)):
        b.x("INSERT INTO usage VALUES(0,?,'pypi.org',?,1)", app, recu)
        b.x("INSERT INTO paires VALUES(?,'pypi.org','','1.1.1.1',443,'tcp',0,0)", app)
        b.x("INSERT INTO alertes(t,regle,app,service,faits) VALUES(0,'clair',?,'pypi.org','{}')", app)
    Moteur(b, tmp_path)
    assert [tuple(r) for r in b.q("SELECT * FROM usage")] == [(0, "Python", "pypi.org", 12, 2)]
    assert len(b.q("SELECT * FROM paires")) == len(b.q("SELECT * FROM alertes")) == 1
