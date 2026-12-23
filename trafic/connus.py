"""Applications et services courants, expliqués sans IA et sans rien envoyer."""
import ipaddress
import re
from pathlib import PureWindowsPath

# exécutable -> (nom affiché, explication)
APPS = {
    "chrome.exe": ("Chrome", "Il charge les pages que tu ouvres. Le contenu est chiffré : on voit le site contacté, jamais ce que tu y fais."),
    "msedge.exe": ("Edge", "Il charge les pages que tu ouvres. Windows s’en sert aussi pour certaines fenêtres."),
    "firefox.exe": ("Firefox", "Il charge les pages que tu ouvres."),
    "brave.exe": ("Brave", "Il charge les pages que tu ouvres."),
    "opera.exe": ("Opera", "Il charge les pages que tu ouvres."),
    "msedgewebview2.exe": ("Edge intégré", "Une page web affichée à l’intérieur d’une autre application, comme les widgets de Windows."),
    "svchost.exe": ("Services Windows", "Windows télécharge ses mises à jour, règle l’heure et vérifie la connexion."),
    "system": ("Windows", "Le cœur de Windows, par exemple pour le partage de fichiers."),
    "onedrive.exe": ("OneDrive", "Il copie tes fichiers vers ton espace en ligne. Envoyer beaucoup de données est normal pour lui."),
    "msmpeng.exe": ("Antivirus Windows", "Microsoft Defender vérifie des fichiers et met à jour ses protections."),
    "explorer.exe": ("Explorateur Windows", "Le bureau et les dossiers de Windows."),
    "searchhost.exe": ("Recherche Windows", "La recherche du menu Démarrer, qui interroge aussi Bing."),
    "startmenuexperiencehost.exe": ("Menu Démarrer", "Le menu Démarrer de Windows."),
    "backgroundtaskhost.exe": ("Tâches Windows", "Windows met à jour ses applications et leurs notifications en arrière-plan."),
    "backgroundtransferhost.exe": ("Tâches Windows", "Windows met à jour ses applications et leurs notifications en arrière-plan."),
    "smartscreen.exe": ("SmartScreen", "Windows vérifie que les fichiers et les sites ouverts ne sont pas dangereux."),
    "widgets.exe": ("Widgets Windows", "La météo et les actualités de la barre des tâches."),
    "microsoftedgeupdate.exe": ("Mise à jour d’Edge", "Il cherche les nouvelles versions d’Edge."),
    "googleupdate.exe": ("Mise à jour de Google", "Il cherche les nouvelles versions de Chrome."),
    "spotify.exe": ("Spotify", "Il charge la musique depuis ses serveurs."),
    "discord.exe": ("Discord", "Il échange des messages, et de la voix pendant un appel."),
    "whatsapp.exe": ("WhatsApp", "Il synchronise tes messages avec ton téléphone."),
    "whatsapp.root.exe": ("WhatsApp", "Il synchronise tes messages avec ton téléphone."),
    "teams.exe": ("Teams", "Il échange des messages, et du son ou de la vidéo pendant une réunion."),
    "ms-teams.exe": ("Teams", "Il échange des messages, et du son ou de la vidéo pendant une réunion."),
    "zoom.exe": ("Zoom", "Il transmet le son et la vidéo de tes réunions."),
    "steam.exe": ("Steam", "Il télécharge tes jeux et leurs mises à jour."),
    "steamwebhelper.exe": ("Steam", "Il télécharge tes jeux et leurs mises à jour."),
    "epicgameslauncher.exe": ("Epic Games", "Il télécharge tes jeux et leurs mises à jour."),
    "code.exe": ("VS Code", "Il met à jour ses extensions et synchronise tes réglages."),
    "git-remote-https.exe": ("Git", "Il envoie ou récupère du code depuis un dépôt en ligne."),
    "python.exe": ("Python", "Un script Python utilise le réseau. Cet outil en est un."),
    "pythonw.exe": ("Python", "Un script Python utilise le réseau."),
    "winword.exe": ("Word", "Il enregistre tes documents en ligne et vérifie ta licence."),
    "excel.exe": ("Excel", "Il enregistre tes fichiers en ligne et vérifie ta licence."),
    "outlook.exe": ("Outlook", "Il relève et envoie tes mails."),
    "olk.exe": ("Outlook", "Il relève et envoie tes mails."),
    "claude.exe": ("Claude", "Il envoie tes messages à l’assistant et reçoit ses réponses."),
}

# domaine principal -> (nom affiché, explication)
_S = {
    ("youtube.com", "googlevideo.com", "ytimg.com"): ("YouTube", "Les vidéos YouTube et leurs images. La vidéo pèse lourd, un gros volume est normal."),
    ("google.com", "google.fr", "googleapis.com", "gstatic.com", "googleusercontent.com", "gvt1.com", "gvt2.com", "1e100.net"): ("Google", "Les services de Google : recherche, polices, connexion au compte, mises à jour de Chrome."),
    ("doubleclick.net", "googlesyndication.com", "google-analytics.com", "googletagmanager.com", "googleadservices.com"): ("Publicité Google", "Publicités et mesure d’audience placées sur beaucoup de sites."),
    ("microsoft.com", "windows.com", "windowsupdate.com", "msftconnecttest.com", "live.com", "microsoftonline.com", "msedge.net", "azureedge.net", "office.com", "office.net", "msn.com", "bing.com", "skype.com", "s-microsoft.com", "windows.net", "azure.com", "microsoftpersonalcontent.com"): ("Microsoft", "Les services de Microsoft : mises à jour, compte, Office, OneDrive."),
    ("spotify.com", "scdn.co", "spotifycdn.com"): ("Spotify", "La musique, les pochettes et les listes de lecture."),
    ("discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media"): ("Discord", "Les messages, les images et les appels de Discord."),
    ("facebook.com", "fbcdn.net", "facebook.net", "instagram.com", "cdninstagram.com", "whatsapp.net", "whatsapp.com"): ("Meta", "Facebook, Instagram et WhatsApp appartiennent à Meta. Beaucoup de sites contiennent aussi ses traceurs."),
    ("netflix.com", "nflxvideo.net", "nflximg.net"): ("Netflix", "Films et séries. Un gros volume est normal."),
    ("twitch.tv", "ttvnw.net", "jtvnw.net"): ("Twitch", "Vidéo en direct. Un gros volume est normal."),
    ("tiktok.com", "tiktokcdn.com", "tiktokv.com", "ttwstatic.com"): ("TikTok", "Les vidéos TikTok."),
    ("steampowered.com", "steamcontent.com", "steamstatic.com", "steamserver.net"): ("Steam", "Téléchargement des jeux et boutique Steam."),
    ("github.com", "githubusercontent.com", "githubassets.com"): ("GitHub", "Un site où l’on héberge du code."),
    ("cloudflare.com", "cloudflare-dns.com", "cloudflareinsights.com"): ("Cloudflare", "Un intermédiaire qui accélère et protège une grande partie des sites web."),
    ("akamaized.net", "akamai.net", "akamaiedge.net", "akamaihd.net"): ("Akamai", "Des serveurs relais qui livrent les fichiers de nombreux sites, dont Windows."),
    ("fastly.net", "fastlylb.net"): ("Fastly", "Des serveurs relais qui livrent les fichiers de nombreux sites."),
    ("amazonaws.com", "cloudfront.net"): ("Amazon Web Services", "L’hébergeur d’Amazon. De nombreux sites et applications y sont installés."),
    ("mozilla.org", "mozilla.net", "firefox.com", "mozilla.com"): ("Mozilla", "Les mises à jour et la synchronisation de Firefox."),
    ("anthropic.com", "claude.ai", "claude.com"): ("Anthropic", "L’IA Claude. C’est aussi là que cet outil demande ses explications, si tu l’as activé."),
    ("openai.com", "chatgpt.com", "oaistatic.com"): ("OpenAI", "L’IA ChatGPT."),
    ("apple.com", "icloud.com", "mzstatic.com"): ("Apple", "Les services d’Apple, comme iCloud."),
    ("spamhaus.org",): ("Spamhaus", "La liste d’adresses malveillantes que cet outil télécharge une fois par jour."),
    ("wikipedia.org", "wikimedia.org"): ("Wikipédia", "L’encyclopédie en ligne et ses images."),
}
SERVICES = {d: v for ds, v in _S.items() for d in ds}

# Plages publiées par les deux sociétés (gstatic.com/ipranges/goog.json et cloudflare.com/ips), relevées en décembre 2026.
# Celles que Google loue à ses clients sont laissées de côté : n'importe qui peut y installer un serveur.
_PLAGES = {
    "google.com": """8.8.4.0/24 8.8.8.0/24 64.233.160.0/19 66.102.0.0/20 66.249.64.0/19 72.14.192.0/18 74.125.0.0/16
        108.177.0.0/17 142.250.0.0/15 172.217.0.0/16 172.253.0.0/16 173.194.0.0/16 192.178.0.0/15 209.85.128.0/17
        216.58.192.0/19 216.239.32.0/19 2001:4860::/32 2404:6800::/32 2607:f8b0::/32 2800:3f0::/32 2a00:1450::/32 2c0f:fb50::/32""",
    "cloudflare.com": """173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18
        190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14
        172.64.0.0/13 131.0.72.0/22""",
}
PLAGES = [(ipaddress.ip_network(r), d) for d, rs in _PLAGES.items() for r in rs.split()]

LOCAL = "Réseau local"
INCONNUE = "Programme non identifié"


def nom_fichier(chemin: str) -> str:
    return PureWindowsPath(chemin).name if "\\" in chemin else chemin.rsplit("/", 1)[-1]


def app_affichee(chemin: str) -> str:
    """Nom lisible d'un programme à partir de son chemin complet."""
    exe = re.sub(r"^(pythonw?)\d[\d.]*(\.exe)$", r"\1\2", nom_fichier(chemin), flags=re.I)
    return APPS.get(exe.lower(), (exe,))[0] if exe else INCONNUE


def service_affiche(domaine: str) -> str:
    """Nom lisible d'un site, ou du propriétaire d'une adresse sans nom. Les règles, elles, gardent l'adresse brute."""
    try:
        ip = ipaddress.ip_address(domaine)
        domaine = next((d for r, d in PLAGES if ip.version == r.version and ip in r), domaine)
    except ValueError:
        pass
    return SERVICES.get(domaine, (domaine,))[0]


TEXTE_APP = {n: t for n, t in APPS.values()}
TEXTE_SERVICE = {n: t for n, t in SERVICES.values()}
TEXTE_SERVICE[LOCAL] = "Ta box, ton imprimante ou un autre appareil du même réseau. Ces échanges ne sortent pas sur internet."
TEXTE_APP[INCONNUE] = "La connexion était trop courte, ou ouverte avant le lancement de l’outil. On ne sait pas quel programme l’utilise."
