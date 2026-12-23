"""Une seule copie de l'outil à la fois, et aucun dumpcap oublié derrière elle."""
import sys

import psutil


def est_outil(commande):
    """Reconnaît « python -m trafic » (ou sa démo), quelle que soit la version."""
    if len(commande) < 3 or "python" not in commande[0].lower().replace("\\", "/").rsplit("/", 1)[-1]:
        return False
    return commande[1:] in (["-m", "trafic"], ["-m", "trafic", "demo"])


def est_capture(commande):
    """Reconnaît un dumpcap lancé par l'outil : il écrit dans son dossier."""
    if not commande or "dumpcap" not in commande[0].lower() or "-w" not in commande[:-1]:
        return False
    morceaux = commande[commande.index("-w") + 1].replace("\\", "/").split("/")
    return morceaux[-1] == "trafic.pcapng" and (".trafic-pc" in morceaux or "TraficPC" in morceaux)


def autres(reconnait):
    """Processus plus anciens que nous. Nos propres parents ont la même ligne de commande, on les garde."""
    moi = psutil.Process()
    famille = {moi.pid} | {p.pid for p in moi.parents()}
    trouves = []
    for p in psutil.process_iter():
        try:
            if p.pid not in famille and reconnait(p.cmdline()) and (p.create_time(), p.pid) < (moi.create_time(), moi.pid):
                trouves.append(p)
        except (psutil.Error, OSError):
            continue
    return trouves


def arreter(processus):
    """Arrête les processus donnés et renvoie ceux qui résistent."""
    for p in processus:
        try:
            p.terminate()
        except psutil.Error:
            pass
    restants = psutil.wait_procs(processus, timeout=8)[1]
    for p in restants:
        try:
            p.kill()
        except psutil.Error:
            pass
    return psutil.wait_procs(restants, timeout=3)[1]


def remplacer_anciennes():
    """Ferme les copies déjà ouvertes, puis les captures qu'elles laissent. Renvoie combien, et si tout est fermé."""
    anciennes = autres(est_outil)
    restants = arreter(anciennes) + arreter(autres(est_capture))
    return len(anciennes), not restants


_groupe = None


def lier(proc):
    """Windows ferme ce programme avec le nôtre, même si la fenêtre noire est fermée d'un coup."""
    global _groupe
    if sys.platform != "win32":
        return
    import ctypes
    from ctypes import wintypes

    class Base(ctypes.Structure):
        _fields_ = [("temps_processus", ctypes.c_int64), ("temps_groupe", ctypes.c_int64), ("options", wintypes.DWORD),
                    ("min", ctypes.c_size_t), ("max", ctypes.c_size_t), ("nombre", wintypes.DWORD),
                    ("affinite", ctypes.c_size_t), ("priorite", wintypes.DWORD), ("ordre", wintypes.DWORD)]

    class Etendu(ctypes.Structure):
        _fields_ = [("base", Base), ("es", ctypes.c_uint64 * 6), ("memoire", ctypes.c_size_t * 4)]

    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateJobObjectW.restype = wintypes.HANDLE
    k.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    k.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    k.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    if _groupe is None:
        infos = Etendu()
        infos.base.options = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        groupe = k.CreateJobObjectW(None, None)
        if not groupe or not k.SetInformationJobObject(groupe, 9, ctypes.byref(infos), ctypes.sizeof(infos)):
            return
        _groupe = groupe
    k.AssignProcessToJobObject(_groupe, int(proc._handle))
