**Français** | [English](README.en.md)

# Trafic de mon PC

**Sais-tu à qui ton ordinateur parle en ce moment ?** Moi, je ne le savais pas.

Même quand tu ne fais rien, tes applis contactent sans arrêt des serveurs partout sur Internet. La plupart du temps, c'est normal. Mais si un programme envoyait discrètement tes fichiers quelque part, est-ce que tu le verrais ?

Cet outil montre, avec des mots simples, quelle appli de ton PC parle à quel service, et te prévient quand quelque chose semble anormal.

![Tableau de bord en mode démo, avec des données inventées](docs/demo.png)

*Mode démo, avec des données inventées.*

## À quoi ça sert dans la vraie vie

- **Comprendre ce que ton PC fait dans ton dos.** Par exemple, voir que Spotify contacte ses propres serveurs, et que c'est normal.
- **Repérer un programme au comportement étrange**, comme un fichier lancé depuis Téléchargements qui se connecte à Internet.
- **Remarquer une possible fuite de données**, quand beaucoup de données partent d'un coup vers un service jamais utilisé.
- **Savoir quand un mot de passe circule sans protection**, et que d'autres personnes sur le même Wi-Fi pourraient le lire.

L'outil prévient, mais il ne bloque rien et ne remplace pas un antivirus.

## Comment j'ai eu l'idée

Je suis étudiant et je m'intéresse à la cybersécurité. Je sais utiliser Wireshark, l'outil de référence pour observer le trafic d'un ordinateur. Il montre tout, et c'est justement le problème : des milliers de lignes techniques, où il faut déjà savoir quoi chercher.

Je me suis donc posé une question simple : **et si Wireshark parlait comme tout le monde ?** Je voulais voir tout ce qui entre et sort de mon PC, comprendre en un coup d'œil ce qui est normal, et être prévenu quand ça ne l'est pas. Et je voulais que ça serve aussi à quelqu'un qui n'a jamais ouvert Wireshark.

## Ce que j'ai apporté

- **L'idée et l'objectif :** partir d'un outil d'expert et en faire un outil lisible par tous.
- **La simplicité :** une phrase claire par service, et les détails techniques seulement pour ceux qui les veulent.
- **La vie privée d'abord :** j'ai accepté l'IA en ligne à condition que l'envoi soit sûr. Elle est donc désactivée par défaut, et je m'en passe.
- **La légèreté :** l'outil devait tourner sur mon PC, avec 8 Go de RAM et peu de stockage. Il n'y a donc ni IA installée en local, ni Docker.
- **Les essais en conditions réelles :** je l'ai testé sur mon propre trafic Windows 11, avec mon VPN. Ces essais ont révélé des pannes invisibles en simulation, comme une capture refusée à cause de la version de Python du Microsoft Store. Elles ont été corrigées, version après version.

## L'essayer

Il faut Windows 11 et [Python 3](https://www.python.org/downloads/).

1. Clique sur **Code**, puis **Download ZIP**, et décompresse le fichier.
2. Double-clique sur **demo.bat** pour voir le tableau de bord avec des données inventées.
3. Pour voir ton vrai trafic, lance **installer.bat** une seule fois, redémarre ton PC, puis lance **lancer.bat**.

L'installateur ajoute Wireshark et Npcap, qui lisent le trafic, et Sysmon, qui indique à quelle appli il appartient. Le guide complet est ici : [docs/demarrage.md](docs/demarrage.md).

À utiliser seulement sur un ordinateur et un réseau que tu as le droit de surveiller.

## Comment ça marche

1. **Écouter :** l'outil de capture de Wireshark enregistre le trafic par morceaux de 15 secondes.
2. **Identifier :** Sysmon indique quelle appli a ouvert chaque connexion.
3. **Résumer :** l'outil garde l'appli, le service et la quantité de données, puis supprime l'enregistrement.
4. **Vérifier :** cinq règles cherchent les comportements suspects.
5. **Afficher :** tout apparaît sur une page que seul ton PC peut ouvrir.

## Ce qui déclenche une alerte

| Ce que l'outil voit | Ce que ça peut vouloir dire |
| --- | --- |
| Une appli contacte régulièrement une adresse inconnue ou nouvelle | Un logiciel malveillant qui appelle son serveur |
| Une adresse figure sur une liste publique de réseaux criminels | Un contact avec un réseau connu comme dangereux |
| Plus de 200 Mo partent vers un nouveau service en deux heures | Un vol de données |
| Un mot de passe est envoyé sans chiffrement | Quelqu'un sur le même Wi-Fi pourrait le lire |
| Un programme se lance depuis un dossier temporaire, public ou de téléchargement | Un logiciel indésirable |

Une alerte invite à regarder de plus près. Ce n'est pas la preuve d'une attaque.

## Ta vie privée

- **Ton trafic n'est pas conservé.** Chaque enregistrement est supprimé une fois résumé.
- **Les mots de passe ne sont jamais enregistrés.** L'outil note seulement qu'un mot de passe est parti sans protection.
- **Le tableau de bord reste sur ton PC.** Les autres appareils ne peuvent pas l'ouvrir.
- **Les explications par IA sont facultatives et désactivées par défaut.** Je ne les utilise pas moi-même. Si tu les actives, tu vois le texte exact avant le premier envoi. Il contient seulement le nom de l'appli, le domaine du site et une quantité de données arrondie. Un filtre garde sur ton PC les sites sensibles, comme la santé ou la banque, mais il ne peut pas tous les connaître.
- **Ce sont les règles qui donnent l'alerte, pas l'IA.**

## Ses limites

- Il ne peut pas lire le contenu des pages chiffrées (HTTPS), et c'est tant mieux.
- Un logiciel malveillant bien caché dans une appli normale peut passer inaperçu.
- Pendant les téléchargements très rapides, il peut manquer quelques données.
- Il tourne sur mon propre PC Windows 11, mais les alertes n'ont été testées qu'avec des attaques simulées. Je ne sais pas encore combien de fausses alertes il donne au quotidien.

## Comment j'ai utilisé l'IA

J'ai réalisé ce projet avec **Claude**, l'assistant IA d'Anthropic. J'ai décidé quoi construire, pour qui et avec quelles limites, puis j'ai testé chaque étape sur mon PC et demandé les corrections. Claude m'a aidé côté code, surtout pour relier chaque connexion à une appli, les règles d'alerte, la protection du tableau de bord et les tests automatiques.

## Pour les développeurs

```
pip install -r requirements.txt pytest scapy
python -m pytest tests
```

## Crédits

- [Spamhaus DROP](https://www.spamhaus.org/) : la liste publique de réseaux criminels utilisée par une des alertes. © The Spamhaus Project.
- [Figtree](https://github.com/erikdkennedy/figtree) : la police d'écriture gratuite du tableau de bord, sous licence Open Font License (OFL).
- [Wireshark](https://www.wireshark.org/), [Npcap](https://npcap.com/) et [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) : les outils qui rendent la capture possible.
