"""Tableau de bord accessible uniquement depuis ce PC."""
import hmac
import json
import secrets
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import VERSION

WEB = Path(__file__).parent / "web"
FICHIERS = {"/": ("index.html", "text/html; charset=utf-8"), "/app.js": ("app.js", "text/javascript; charset=utf-8"),
            "/style.css": ("style.css", "text/css; charset=utf-8"), "/figtree.woff2": ("figtree.woff2", "font/woff2")}
CSP = "default-src 'none'; img-src data:; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"


class Serveur(ThreadingHTTPServer):
    # Sous Windows, cette option laisserait deux programmes écouter le même port sans erreur.
    allow_reuse_address = sys.platform != "win32"
    allow_reuse_port = False


def creer(moteur, port=8765):
    # Le jeton empêche un site ouvert dans le navigateur de commander l'outil.
    jeton = secrets.token_urlsafe(24)

    class Requete(BaseHTTPRequestHandler):
        server_version, sys_version = f"trafic/{VERSION}", ""

        def log_message(self, *a):
            pass

        def repondre(self, code, corps=b"", type_="application/json; charset=utf-8"):
            self.send_response(code)
            for k, v in (("Content-Type", type_), ("Content-Length", str(len(corps))), ("Content-Security-Policy", CSP),
                         ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"), ("Cache-Control", "no-store")):
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(corps)

        def hote_permis(self):
            # Bloque le « DNS rebinding » : un site qui se ferait passer pour 127.0.0.1.
            return self.headers.get("Host", "") in {f"{h}:{self.server.server_port}" for h in ("127.0.0.1", "localhost")}

        def jeton_permis(self):
            return hmac.compare_digest(self.headers.get("X-Jeton", "").encode(), jeton.encode())

        def do_GET(self):
            if not self.hote_permis():
                return self.repondre(403)
            if self.path in FICHIERS:
                nom, type_ = FICHIERS[self.path]
                corps = (WEB / nom).read_bytes()
                if nom == "index.html":
                    corps = corps.replace(b"__JETON__", jeton.encode()).replace(b"__VERSION__", VERSION.encode())
                return self.repondre(200, corps, type_)
            if self.path == "/api/etat" and self.jeton_permis():
                return self.repondre(200, json.dumps(moteur.etat(), ensure_ascii=False).encode())
            self.repondre(404)

        def do_POST(self):
            if not self.hote_permis() or not self.jeton_permis():
                return self.repondre(403)
            try:
                n = int(self.headers.get("Content-Length", 0))
                if not 0 <= n <= 100_000:
                    return self.repondre(413)
                d = json.loads(self.rfile.read(n) or b"{}")
                if self.path == "/api/alerte":
                    moteur.base.x("UPDATE alertes SET classee=? WHERE app=?", 1 if d["classee"] else 0, str(d["app"]))
                elif self.path == "/api/ia":
                    moteur.ia.regler(d.get("active"), d.get("auto"))
                    moteur.ia.erreur = ""
                    moteur.ia.proposer()
                elif self.path == "/api/ia/envoyer":
                    moteur.ia.envoyer([str(x) for x in d["domaines"]])
                elif self.path == "/api/ia/garder":
                    moteur.ia.garder([str(x) for x in d["domaines"]])
                else:
                    return self.repondre(404)
            except (KeyError, TypeError, ValueError, AttributeError):
                return self.repondre(400)
            self.repondre(200, b"{}")

    return Serveur(("127.0.0.1", port), Requete), jeton
