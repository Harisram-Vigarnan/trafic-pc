# Démarrage sur Windows 11 Famille

Décompresse le zip dans un dossier simple, par exemple `Documents\trafic-pc`. Windows peut afficher un avertissement au premier lancement, car ces fichiers ne sont pas signés : clique sur « Informations complémentaires », puis « Exécuter quand même ».

## Installer

1. Double-clique sur **installer.bat** et accepte la demande d'administrateur. Il installe ce qui manque : Wireshark, Npcap, Sysmon et Python.
2. Dans la fenêtre de Npcap, laisse **décochée** la case « Restrict Npcap driver's access to Administrators only ».
3. Redémarre le PC une fois.
4. Lance **etat.bat**. Tu dois lire `Capture : OK`, puis un nombre de paquets lus.
5. Lance **lancer.bat**. Le tableau de bord s'ouvre dans ton navigateur.

Pour voir le rendu avant d'installer Wireshark, **demo.bat** suffit. Il lui faut seulement Python.

## Mettre à jour

Décompresse le nouveau zip par-dessus l'ancien dossier, puis lance **lancer.bat**. L'ancienne copie se ferme toute seule et ton historique est gardé.

## Activer l'IA (facultatif)

Tout marche sans elle. Pour l'essayer :

1. Crée une clé sur [platform.claude.com](https://platform.claude.com), et fixe une petite limite de dépense mensuelle.
2. Lance **cle.bat** et colle la clé. Elle va dans le Gestionnaire d'identification de Windows. Ne la mets jamais dans un fichier, sur GitHub ou dans une conversation.
3. Relance **lancer.bat**, puis coche « Utiliser l'IA » en bas du tableau de bord.
4. Relis les envois proposés. Décoche ou garde sur ton PC ce que tu ne veux pas partager.

### Ce qui part, et ce qui ne part pas

| Part, avec ton accord | Ne part jamais dans le texte |
| --- | --- |
| Le nom de l'application, si elle est très connue | Le contenu de tes échanges |
| Le domaine principal, comme `lemonde.fr` | La page ou le sous-domaine visité |
| Un volume arrondi, comme « 10 à 100 Mo » | Ton nom d'utilisateur, le nom du PC, les chemins de fichiers |

Trois choses à savoir :

- **Anthropic voit ton adresse IP**, comme tous les sites que tu contactes. Elle n'est pas dans le texte envoyé, mais aucune connexion internet ne peut la cacher sans VPN.
- **Tes domaines restent une information sur toi**, et ils sont liés à ton compte API. La liste des sites sensibles ne peut pas tout prévoir, relis donc avant d'envoyer. Tu peux la compléter dans `trafic\donnees\sensibles.txt`.
- **Anthropic supprime ces données sous 30 jours, sauf exceptions** (obligation légale, abus), et n'a pas le droit d'entraîner ses modèles dessus : [conservation](https://privacy.claude.com/en/articles/7996866-how-long-do-you-store-my-organization-s-data.), [conditions commerciales](https://www.anthropic.com/legal/commercial-terms).

Sans IA, l'outil ne contacte qu'un site : spamhaus.org, une fois par jour, pour télécharger la liste d'adresses malveillantes. Il n'y envoie rien sur toi.

## Dépannage

| Message | Solution |
| --- | --- |
| Le tableau de bord affiche une ancienne version | Ferme toutes les fenêtres noires, puis relance lancer.bat. Le numéro de version est en haut de la page. |
| Capture : autre chose que OK | Copie tout ce qu'affiche etat.bat. |
| Sysmon : inaccessible | Avec Wireshark 5, l'outil marche quand même, avec moins de détails. Redémarre le PC. Si cela continue, fais un clic droit sur etat.bat, « Exécuter en tant qu'administrateur ». Si Sysmon devient actif, c'est le droit de lecture qui manque. |
| L'installation de Wireshark échoue | Télécharge « Windows x64 Installer » sur [wireshark.org](https://www.wireshark.org/download.html), installe-le avec Npcap, puis relance installer.bat. |
| La carte réseau n'est pas visible | Réinstalle Npcap depuis Wireshark. |
| Un VPN est signalé | Coupe le VPN pour voir le détail du trafic. Avec lui, Wireshark ne voit parfois qu'un tunnel chiffré. |
| Beaucoup de « Programme non identifié » | Normal au début, pour les connexions ouvertes avant l'outil. |

## Désinstaller

Lance **desinstaller.bat**, puis supprime le dossier et `%USERPROFILE%\.trafic-pc`. Wireshark, Npcap et Python se retirent dans les paramètres de Windows.
