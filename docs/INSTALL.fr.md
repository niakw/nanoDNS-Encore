# Installation sécurisée — console firmware 13.60

**Dernière Release 0.4-13.60.5 :** chemin DNS testé sur firmware 13.60, 57/57 blocages A locaux, 4/4 résolutions A autorisées dans deux journaux. Extinction, veille et réveil non établis.

**Langues :** [English (default)](INSTALL.md) | Français

## Installation directe par Payload Manager — recommandée

**Si Payload Manager est déjà installé, ajoute le catalogue JSON directement : aucun ZIP ni payload local préalable n'est nécessaire.**

1. Ouvre **Payload Manager → Paramètres → Gérer les sources → Ajouter une source**.
2. Colle **`https://raw.githubusercontent.com/niakw/nanoDNS-Encore/main/payloads/payloads.json`**. Le miroir alternatif est `https://raw.githubusercontent.com/niakw/nanoFIREWALL-Encore/main/payloads/payloads.json`. Chacun contient **les deux applications Encore** : **n'ajoute qu'une seule URL**.
3. Actualise le catalogue, sélectionne **nanoDNS-Encore** (différent du nanoDNS 0.4 original de Drakmor) et clique sur **Installer**. L'ELF stable est installé dans un slot géré par la source `repo/nanodns-encore@…`.
4. Pour une première installation, lance **un seul** résident nanoDNS. Si aucun profil compatible n'existe, l'ELF crée `/data/nanodns/nanodns4096.ini` depuis son profil embarqué ; si le fichier préféré est absent mais que `nanodns.ini` existe, ce dernier reste utilisé. Aucun fichier personnalisé n'est écrasé.
5. Une fois nanoDNS installé, renseigne **les deux DNS réseau de la console avec `127.0.0.1`**, puis contrôle l'écoute et les règles dans `/data/nanodns/nanodns.log`. Pour l'autoload, n'active **que** `repo/nanodns-encore@…`.
6. En cas de migration, **désactive l'ancien autoload et arrête l'ancien résident avant de lancer celui-ci** ; voir les étapes de migration ci-dessous. Deux résidents se disputeraient le port UDP 53.

Le catalogue suit les releases stables et leurs SHA-256. **Pas de transfert FTP/ZIP ni de slot local si Payload Manager peut charger la source.** Sans accès au catalogue ou si la préparation initiale échoue, utilise [le ZIP/FTP manuel](#installation-manuelle-par-zip--alternative). Ne réduis pas les protections réseau uniquement pour récupérer le catalogue.

## Installation manuelle par ZIP — alternative

**[Télécharger le ZIP d'installation](https://github.com/niakw/nanoDNS-Encore/releases/download/v0.4-13.60.5/nanodns-13.60-v0.4-13.60.5-install.zip)** · [Release GitHub et empreintes](https://github.com/niakw/nanoDNS-Encore/releases/tag/v0.4-13.60.5)

L'archive contient **exactement trois fichiers**, sans installation automatique, script ni modification de la configuration d'autoload :

```text
data/
├── pldmgr/payloads/local/nanodns/nanodns.elf
├── nanodns/nanodns4096.ini
└── nanodns/link-payload-custom-repo.md
```

Les **deux chemins définitifs** sur la console sont :

- `/data/pldmgr/payloads/local/nanodns/nanodns.elf` — notre nouveau payload indépendant.
- `/data/nanodns/nanodns4096.ini` — profil Release 1719 règles, 0 exception, Control D et AdGuard.

**Décompresse le ZIP sur ton Mac puis transfère par FTP le dossier `data/` en le fusionnant avec le `/data/` de la console.** Il faut que les fichiers se retrouvent aux chemins ci-dessus. **Ne copie pas `data/` à l'intérieur de `/data/` : cela créerait `/data/data/`.** Crée les sous-dossiers manquants si nécessaire. Le ZIP n'est **pas** un installateur autonome.

Le ZIP est assemblé depuis l'ELF et l'INI **déjà publiés dans cette Release**, contrôlés avec `SHA256SUMS`. Le workflow vérifie aussi les fichiers internes du ZIP avant publication.

## Suivi des mises à jour du dépôt

L'installation directe par le catalogue ci-dessus est **gérée par la source dès le départ**. Le ZIP manuel installe un payload **local**, non associé aux mises à jour du catalogue. Voir le [guide de transfert autoload et de migration](PAYLOAD_MANAGER_MIGRATION.fr.md) ([English](PAYLOAD_MANAGER_MIGRATION.md)) pour migrer sans lancer deux services DNS et revenir en arrière en sécurité.

## Migration depuis le nanoDNS 0.4 officiel de Drakmor

**L'ordre compte : les deux versions peuvent être stockées sur la console, mais ne doivent jamais être exécutées ni démarrées automatiquement ensemble.**

1. **Sauvegarde l'ancienne version.** Conserve l'ancien ELF provenant du catalogue, par exemple `/data/pldmgr/payloads/repo/nanodns@e8cce5d1/nanoDNS_0.4.elf`, ou copie-le sur ton Mac. Sauvegarde aussi `/data/nanodns/nanodns.ini` et `/data/nanodns/nanodns.log`. Garde le WAN bloqué par ta box/ton pare-feu externe (IPv4 et IPv6), tout en conservant les accès FTP et chargeur en LAN.
2. **Supprime ou désactive l'ancien nanoDNS dans Payload Manager.** **Option A :** une fois sauvegardé, désinstalle nanoDNS 0.4 **depuis l'interface de Payload Manager**. **Option B (recommandée pour les premiers tests) :** conserve-le sur le disque, mais **désactive son autoload**. Si un autre autoloader charge également nanoDNS, enlève ou désactive cette entrée. Ne supprime surtout pas Payload Manager ni les autres payloads.
3. **Ferme l'ancien processus.** Utilise la fonction d'arrêt normale de Payload Manager si elle est prise en charge ; sinon **éteins entièrement la console et redémarre-la** après avoir désactivé l'autoload d'origine. Ne tente ni remplacement à chaud d'un ELF actif ni arrêt forcé par `SIGKILL`. Enlever une entrée du boot auto **n'arrête pas** le processus déjà lancé.
4. **Installe directement depuis le catalogue.** Dans **Paramètres → Gérer les sources**, ajoute `https://raw.githubusercontent.com/niakw/nanoDNS-Encore/main/payloads/payloads.json` (ou le miroir Firewall, **jamais les deux**). Actualise et clique sur **Installer** pour **nanoDNS-Encore**. Le nouveau slot est `repo/nanodns-encore@…` ; le ZIP manuel et `local/nanodns` sont des alternatives de secours. N'écrase pas l'ancien dossier d'origine `repo/nanodns@e8cce5d1`.
5. **Contrôle le slot et le profil.** Vérifie `/data/nanodns/nanodns4096.ini` (créé au premier démarrage s'il n'existe aucun INI compatible) et préserve tout ancien `nanodns.ini` personnalisé. Actualise le manager si la fiche n'apparaît pas.
6. **Remplace l'autoload, sans doublon.** Une fois l'ancien service arrêté, active **uniquement** `repo/nanodns-encore@…` et désactive l'ancien nanoDNS 0.4 dans tous les chargeurs. Pour un ZIP hors ligne uniquement, utilise `local/nanodns`. Deux résidents se disputeraient le port UDP 53.
7. **Vérifie le DNS.** Les DNS **primaire et secondaire configurés sur la console** restent `127.0.0.1`. Dans le nouveau `nanodns.ini`, les quatre DNS sont renseignés dans `[upstream]` dans cet ordre : `76.76.2.0`, `76.76.10.0`, `94.140.14.140`, `94.140.14.141`. Consulte le nouveau `/data/nanodns/nanodns.log` : écoute active, `1719 rule(s)`, `0 exception(s)`, réponses bloquées localement et résolution de domaines autorisés si tu permets volontairement certaines connexions.
8. **Teste l'extinction et le redémarrage.** Suis le [protocole matériel](TEST_PLAN.fr.md) : extinction complète, allumage, réveil à la manette, veille/reprise et absence de chargement double. **La correction n'est pas encore démontrée sur console réelle.**

**Retour arrière :** retire/désactive l'autoload du nouveau payload, éteins normalement, rétablis l'ancien INI et l'ancien ELF (ou réactive son entrée repo sauvegardée), puis laisse **uniquement l'ancienne version** en démarrage automatique. Conserve les anciens et nouveaux logs.

## Première installation (aucun ancien nanoDNS)

**Si Payload Manager est présent, ajoute directement la source JSON**, comme expliqué [au début du guide](#installation-directe-par-payload-manager--recommandée). Aucun ZIP ou `local/nanodns` n'est nécessaire : l'ELF fournit son INI par défaut si besoin. Configure les deux DNS réseau sur `127.0.0.1`, vérifie les logs et active seulement `repo/nanodns-encore@…` si tu choisis l'autoload. Sans source accessible, le ZIP/FTP manuel reste possible.

## Lanceur et ordre d'autoload recommandés

Pour le démarrage automatique, utilise **[WebKit Autoloader](https://github.com/itsPLK/ps5-webkit-autoloader)** avec **[Payload Manager](https://github.com/itsPLK/ps5-payload-manager)**. WebKit Autoloader prend en charge les firmwares 3.00 à 13.60 et peut lancer Payload Manager ; Payload Manager gère ensuite la liste Autoload des payloads locaux.

Pour nanoDNS seul, active **`repo/nanodns-encore@…`** dans Payload Manager (`local/nanodns` uniquement en installation ZIP manuelle). Si nanoFirewall-Encore est également installé, garde nanoDNS en seconde position **une fois le démarrage automatique nanoFirewall autorisé par son hardware gate** :

```text
repo/nanofirewall-encore@…
!1000
repo/nanodns-encore@…
```

nanoFirewall est placé en premier afin que sa politique paquet/routage soit établie avant la couche DNS. Les deux projets restent indépendants et nanoDNS doit continuer à fonctionner sans nanoFirewall. Évite les doublons entre l'autoload Payload Manager et un `autoload.txt` séparé de WebKit Autoloader.

## DNS amont Control D et AdGuard

Les domaines **autorisés** sont résolus par les quatre DNS amont sans filtrage, configuré dans le **fichier INI**, et non dans les DNS réseau de la console :

```ini
[upstream]
server=76.76.2.0
server=76.76.10.0
server=94.140.14.140
server=94.140.14.141
timeout_ms=1500
```

L'UDP entre nanoDNS et les résolveurs reste non chiffré. Le délai de 1 500 ms est individuel à chaque serveur (jusqu'à 6 secondes de délais de réponse pour les quatre tentatives). Le nouvel ELF n'écrase pas automatiquement un ancien fichier INI : le ZIP contient les deux fichiers pour éviter le mélange entre ancien et nouveau profil.

## Sécurité, limites et crédits

- nanoDNS filtre le DNS, **pas les connexions réseau en général** : IP directes, IP en cache, DNS alternatifs/chiffrés, DNS TCP, domaines inconnus et accès avant lancement nécessitent un pare-feu externe pour interdire strictement le WAN.
- Ne teste pas les blocages en ouvrant des services interdits ni en lançant une demande de mise à jour système.
- Extinction, veille et réveil à la manette restent **à valider sur le matériel 13.60**.
- Le chemin de l'ancien slot donné en exemple provient d'une installation précise : le suffixe du dossier peut varier d'une console à l'autre.
- **Crédits et licence :** [Drakmor](https://github.com/drakmor/nanoDNS), GPL-3.0 ; [blocklist communautaire](https://github.com/niakw/nanodns-console-blocklist) ; [nanoDNS 13.60 indépendant](https://github.com/niakw/nanoDNS-Encore).

Voir [sécurité](../SECURITY.fr.md), [politique DNS](DNS_POLICY.fr.md), [tests](TEST_PLAN.fr.md).
