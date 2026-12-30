# Vérification Minecraft

Outil de vérification pour le staff d'un serveur Minecraft. Le joueur colle une commande dans PowerShell, accepte, et le staff reçoit un récap sur Discord : mods, logs, traces de cheat et verdict.

Windows 10 ou 11, sans droits administrateur. Rien n'est installé ni modifié sur le PC du joueur.

## Mise en place (une seule fois)

1. Mets ces fichiers dans un dépôt GitHub **public**.
2. Dans Discord : paramètres du salon > Intégrations > Webhooks > Nouveau webhook, puis copie l'adresse. Utilise un salon réservé au staff.
3. Double-clique sur `staff.cmd` et réponds aux questions. L'adresse du dépôt a cette forme : `https://raw.githubusercontent.com/PSEUDO/DEPOT/main`

Tu peux choisir un salon différent pour le récap, les mods et les logs. Pour changer ces réglages : `staff.cmd -Reglages`.

Tes webhooks restent dans `staff.config.json`, sur ton PC. Ne mets jamais ce fichier sur GitHub.

## Faire une vérification

1. Demande au joueur de partager son écran et de **garder son jeu ouvert**.
2. Lance `staff.cmd` et tape son pseudo. La commande est copiée, avec un code unique.
3. Le joueur la colle dans PowerShell (ou l'invite de commandes), lit ce qui est analysé, et tape `OUI`.
4. Vérifie que le code du récap est bien celui affiché chez toi.

Si le joueur refuse, rien n'est lu ni envoyé.

## Launchers couverts

Minecraft Java : launcher officiel, Modrinth, CurseForge, Prism, MultiMC, PolyMC, ATLauncher, GDLauncher, FTB, Technic, TLauncher, HMCL, Lunar, Feather, LabyMod, Badlion, Salwyrr et NoRisk.

Les autres launchers et les dossiers déplacés sont cherchés d'après leur nom ou leur contenu (dossier `mods` à côté de `config`, `logs`, `saves`...), sur tous les disques, sur quelques niveaux de profondeur. Le jeu ouvert est retrouvé où qu'il soit, si le launcher indique son dossier au lancement. Bedrock n'est pas analysé.

## Lire le résultat

| Verdict | Sens |
|---|---|
| RIEN DÉTECTÉ | Aucune trace connue. Ne prouve pas que le joueur est clean. |
| À VÉRIFIER | Mod selon ton règlement (minimap, freecam...), mod retiré récemment, fichier modifié |
| SUSPECT | Traces d'un cheat, mod caché ou désactivé, dossier mods modifié pendant le jeu |
| TRICHE DÉTECTÉE | Cheat connu présent, ou plusieurs fonctions de triche dans le code d'un mod |

Pour chaque mod :

- `OFFICIEL` : le fichier est identique à une version publiée sur Modrinth. Cela prouve son origine, pas qu'il est autorisé chez toi.
- `INCONNU` : absent de Modrinth et rien de suspect trouvé. C'est souvent normal (OptiFine, mods CurseForge), mais regarde le nom.

**Le résultat est un indice, pas une preuve.** Regarde toujours le détail avant de sanctionner.

## Limites

- Un cheat injecté en mémoire puis effacé, ou dont le code est chiffré, peut passer inaperçu.
- Le script tourne sur le PC du joueur : quelqu'un de doué peut fausser le résultat. D'où le partage d'écran.
- La commande contient l'adresse du webhook : le joueur peut la voir, envoyer de faux messages ou supprimer le webhook. Utilise un webhook dédié et recrée-le en cas d'abus.

- Le code d'un mod officiel Modrinth n'est analysé que pour le jeu ouvert. Dans les autres installations, seuls son nom et son empreinte sont vérifiés.
- L'analyse du code des mods s'arrête vers 60 secondes. Les mods non lus sont alors marqués `A VERIFIER`.
- Si rien ne bouge dans la fenêtre, demande au joueur d'appuyer sur Entrée : un clic dedans peut la mettre en pause.

## Personnaliser

`config.json` :

- `serverName` : nom affiché au joueur
- `logDays` : nombre de jours de logs analysés
- `extendedScan` : cherche aussi les noms de cheats dans Téléchargements, Bureau, Corbeille et programmes ouverts
- `colors` : couleurs Discord par niveau

`signatures.json` : liste des cheats (`cheats`), des mods soumis à ton règlement (`restricted`) et des mots recherchés dans le code (`strings`).

## Données

Lu : noms de dossiers des disques (pour trouver les installations), dossiers et logs Minecraft, options de lancement et DLL du jeu en cours, et les noms de fichiers cités plus haut si `extendedScan` est actif. Envoyé au staff : liste des mods, traces, pseudos Minecraft. Envoyé à Modrinth : empreintes SHA-1 des mods.

Mots de passe, comptes, navigateur et messages ne sont jamais lus. Le chat du jeu n'est pas transmis. Jetons, adresses IP et emails sont masqués. Le joueur garde une copie du rapport.
