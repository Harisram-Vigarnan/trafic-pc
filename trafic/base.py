"""Stockage SQLite : seulement des résumés, jamais le contenu des paquets."""
import sqlite3
import threading
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS usage(heure INT, app TEXT, service TEXT, recu INT, envoye INT, PRIMARY KEY(heure, app, service));
CREATE TABLE IF NOT EXISTS paires(app TEXT, service TEXT, chemin TEXT, ip TEXT, port INT, proto TEXT, debut REAL, fin REAL, PRIMARY KEY(app, service));
CREATE TABLE IF NOT EXISTS contacts(app TEXT, service TEXT, t REAL);
CREATE INDEX IF NOT EXISTS i_contacts ON contacts(app, service, t);
CREATE TABLE IF NOT EXISTS journal(t REAL, app TEXT, service TEXT);
CREATE TABLE IF NOT EXISTS alertes(id INTEGER PRIMARY KEY, t REAL, regle TEXT, app TEXT, service TEXT, faits TEXT, classee INT DEFAULT 0, UNIQUE(regle, app, service));
CREATE TABLE IF NOT EXISTS reglages(cle TEXT PRIMARY KEY, valeur TEXT);
CREATE TABLE IF NOT EXISTS ia_file(domaine TEXT PRIMARY KEY, envoi TEXT, etat TEXT);
CREATE TABLE IF NOT EXISTS ia_journal(t REAL, domaine TEXT, envoi TEXT, reponse TEXT);
CREATE TABLE IF NOT EXISTS explications(domaine TEXT PRIMARY KEY, texte TEXT);
"""


class Base:
    def __init__(self, chemin):
        if chemin != ":memory:":
            Path(chemin).parent.mkdir(parents=True, exist_ok=True)
        self._c = sqlite3.connect(chemin, check_same_thread=False)
        self._c.row_factory = sqlite3.Row
        self._verrou = threading.RLock()
        if chemin != ":memory:":
            self._c.execute("PRAGMA journal_mode=WAL")
            # Taille plafonnée à environ 100 Mo.
            self._c.execute(f"PRAGMA max_page_count={100_000_000 // self._c.execute('PRAGMA page_size').fetchone()[0]}")
        self._c.executescript(SCHEMA)
        if self.lire("installe") is None:
            self.ecrire("installe", str(time.time()))

    def q(self, sql, *a):
        with self._verrou:
            return self._c.execute(sql, a).fetchall()

    def x(self, sql, *a):
        with self._verrou, self._c:
            return self._c.execute(sql, a).rowcount

    def lot(self, ordres):
        """Plusieurs écritures dans une seule transaction."""
        with self._verrou, self._c:
            for sql, a in ordres:
                self._c.execute(sql, a)

    def lire(self, cle, defaut=None):
        r = self.q("SELECT valeur FROM reglages WHERE cle=?", cle)
        return r[0][0] if r else defaut

    def ecrire(self, cle, valeur):
        self.x("INSERT OR REPLACE INTO reglages VALUES(?,?)", cle, valeur)

    def renommer(self, ancien, nouveau):
        """Range l'historique d'une application sous son nouveau nom."""
        self.lot([
            ("""INSERT INTO usage SELECT heure, ?, service, recu, envoye FROM usage WHERE app=?
                ON CONFLICT DO UPDATE SET recu=recu+excluded.recu, envoye=envoye+excluded.envoye""", (nouveau, ancien)),
            ("DELETE FROM usage WHERE app=?", (ancien,)),
            ("UPDATE OR IGNORE paires SET app=? WHERE app=?", (nouveau, ancien)),
            ("DELETE FROM paires WHERE app=?", (ancien,)),
            ("UPDATE OR IGNORE alertes SET app=? WHERE app=?", (nouveau, ancien)),
            ("DELETE FROM alertes WHERE app=?", (ancien,)),
            ("UPDATE contacts SET app=? WHERE app=?", (nouveau, ancien)),
            ("UPDATE journal SET app=? WHERE app=?", (nouveau, ancien)),
        ])

    def purger(self, maintenant):
        """30 jours de résumés, 2 jours d'horaires détaillés."""
        mois, deux = maintenant - 30 * 86400, maintenant - 2 * 86400
        self.lot([
            ("DELETE FROM usage WHERE heure<?", (mois,)),
            ("DELETE FROM journal WHERE t<?", (mois,)),
            ("DELETE FROM contacts WHERE t<?", (deux,)),
            ("DELETE FROM paires WHERE fin<?", (mois,)),
        ])
