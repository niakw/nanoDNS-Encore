# Publicités, traqueurs et redirections dans le navigateur PS5 — nanoDNS-Encore

**Guide optionnel pour nanoDNS-Encore 0.4-13.60.5 et versions compatibles.** Nous recommandons de créer un compte sur **[AdGuard DNS privé](https://adguard-dns.io/)** afin de disposer d'un filtrage publicitaire et de règles d'autorisation personnalisables. Ce guide n'ajoute pas d'extension au navigateur intégré à la console et ne modifie pas les 1 719 règles de protection du profil fourni avec nanoDNS.

## 1. Ce que peut faire le filtrage DNS

Le navigateur PS5 peut ouvrir des pages comportant des noms de domaines distincts pour les publicités, les traqueurs, les pop-ups ou les redirections vers des sites externes. Un résolveur qui bloque ces noms peut réduire certaines annonces et boucles de redirection.

**Ce que le DNS ne peut pas garantir :** aucune suppression des éléments d'une page HTTPS, aucune inspection du bouton « Télécharger », aucun filtrage fiable des publicités diffusées depuis le même domaine que le contenu légitime, aucune interception des accès directs à une IP, des caches ou des autres voies DNS. Certains sites redirigeront toujours. **La navigation ou le téléchargement sans publicité n'est pas garanti.**

## 2. Option recommandée : compte AdGuard DNS privé/contrôlable

1. Créez un compte sur **https://adguard-dns.io/**, puis accédez au tableau de bord **AdGuard DNS privé**. Les options et quotas dépendent du forfait.
2. Configurez votre serveur et ses listes de filtrage **publicités/traqueurs**, ainsi que les exceptions souhaitées. Ajoutez un appareil ou un profil correspondant à votre réseau/console.
3. Dans les instructions de connexion, choisissez **« Utiliser les adresses des serveurs DNS » → « Adresses des serveurs DNS simples (Plain DNS) »**. Relevez les **deux IPv4 affichées pour votre configuration**.
4. Si AdGuard propose une **IP publique liée**, associez l'IP WAN résidentielle de votre connexion. Une IP WAN dynamique doit être reliée à nouveau si elle change, éventuellement à l'aide d'un service DDNS. Plusieurs appareils partageant cette IP publique peuvent être associés au même profil. Les adresses IP dédiées exclusives relèvent d'une autre offre.
5. Conservez les deux adresses fournies par AdGuard : elles remplacent les deux **`x.x.x.x`** de l'exemple ci-dessous. **Ne gardez jamais ces placeholders dans un fichier actif.**

**« Privé » signifie ici profil DNS personnalisé et contrôlable, pas chiffrement automatique.** nanoDNS-Encore utilise actuellement des upstreams **IPv4 UDP/53 non chiffrés** ; le trafic DNS entre la console et les fournisseurs reste du DNS classique.

Références : [AdGuard : IP liées](https://adguard-dns.io/kb/fr/private-dns/connect-devices/other-options/linked-ip/) · [AdGuard : IP dédiées](https://adguard-dns.io/kb/fr/private-dns/connect-devices/other-options/dedicated-ip/).

## 3. Exemple recommandé — AdGuard privé d'abord, Control D en secours

Modifiez **uniquement la section `[upstream]`** du fichier actif sur la console :

**`/data/nanodns/nanodns4096.ini`**

Si ce fichier n'existe pas, nanoDNS prend **`/data/nanodns/nanodns.ini`** en repli ; modifiez alors uniquement celui-ci. Les deux fichiers ne sont pas fusionnés. Sauvegardez le fichier avant de le changer et conservez vos `[overrides]` et `[exceptions]`.

```ini
[upstream]
# AdGuard DNS privé : remplacer les DEUX x.x.x.x par vos vraies IPv4 AdGuard.
server=x.x.x.x
server=x.x.x.x

# Control D sans filtrage : secours si les résolveurs AdGuard échouent.
server=76.76.2.0
server=76.76.10.0

# Délai maximal par tentative de résolution, en millisecondes.
timeout_ms=1500
```

**Attention :** `x.x.x.x` est une indication, **pas une adresse valide**. Les lignes `server=` doivent contenir les deux véritables IPv4 indiquées par votre tableau de bord AdGuard. Les quatre serveurs restent dans cet ordre. Le délai s'applique à **chaque serveur**, et non à toute la chaîne de résolution.

La PS5 doit continuer à pointer vers nanoDNS : les **deux champs DNS réseau de la console restent à `127.0.0.1`**. Les adresses AdGuard et Control D ne se mettent que **dans le fichier INI de nanoDNS**.

### Ordre réel et comportement du secours

Le code nanoDNS parcourt les upstreams **dans l'ordre** et conserve la première réponse DNS exploitable. Il essaie le serveur suivant pour les échecs réseau, délais dépassés, réponses invalides et codes DNS **SERVFAIL** ou **REFUSED**. Les réponses **NXDOMAIN** et les réponses DNS valides sans adresse sont considérées comme des réponses : elles ne déclenchent normalement pas Control D.

**Important : le secours Control D est volontairement non filtrant.** Si AdGuard est indisponible, il peut laisser résoudre des noms publicitaires non bloqués localement par nanoDNS. Si AdGuard bloque avec **SERVFAIL** ou **REFUSED**, nanoDNS peut également basculer vers Control D. Pour conserver le blocage quand AdGuard répond, préférez, lorsque le service le permet, une réponse de type **0.0.0.0**, **NXDOMAIN** ou une réponse vide valide pour les domaines bloqués.

C'est un compromis **disponibilité prioritaire, pas filtrage strict garanti**. Pour une stratégie sans contournement publicitaire au moindre incident, il faut un secours lui-même filtrant ou accepter une perte de résolution en cas de panne.

## 4. Alternative simple — DNS public AdGuard filtrant

Sans créer de compte, AdGuard fournit des serveurs publics **par défaut** qui filtrent les publicités et les traqueurs :

- **94.140.14.14**
- **94.140.15.15**

```ini
[upstream]
# AdGuard DNS public : blocage publicités et traqueurs.
server=94.140.14.14
server=94.140.15.15

# Control D sans filtrage, en secours.
server=76.76.2.0
server=76.76.10.0
timeout_ms=1500
```

Les adresses `94.140.14.140` et `94.140.14.141` du profil nanoDNS livré **par défaut** correspondent au service **AdGuard non filtrant**, et ne servent donc pas à bloquer les publicités. **Le DNS privé d'AdGuard reste recommandé** : filtres, exclusions et statistiques sont personnalisables selon les fonctionnalités du compte.

Sources : [DNS public AdGuard](https://adguard-dns.io/fr/public-dns.html) · [Control D Unfiltered](https://docs.controld.com/docs/free-dns).

## 5. Activation, contrôle et diagnostic

1. Sauvegardez l'INI, arrêtez normalement nanoDNS, remplacez **tous** les placeholders, puis relancez **une seule instance** du résident ou redémarrez normalement. Le fichier n'est pas rechargé automatiquement à chaque requête.
2. Dans **`/data/nanodns/nanodns.log`**, contrôlez le **chemin de configuration chargé**, les DNS amont, l'écoute sur **`127.0.0.1:53`** et l'absence de `config-load-failed` ou `DEGRADED_LOCAL_ONLY`.
3. Consultez le journal des requêtes dans le tableau de bord AdGuard si votre offre le permet. Pour ce test, utilisez un **domaine non bloqué par les règles locales** : une requête bloquée directement par nanoDNS ne sera jamais transmise à AdGuard.
4. Si des pages ne s'ouvrent plus, examinez les domaines récemment bloqués par AdGuard, puis définissez une exclusion **ciblée** si nécessaire. Un site utilisant le même domaine pour ses publicités et son contenu peut être impossible à nettoyer uniquement par DNS.

| Symptôme | Vérification |
| --- | --- |
| Publicités toujours présentes | Domaine commun au contenu, secours Control D, filtrage AdGuard trop léger, autre DNS/caches |
| Rien dans le tableau AdGuard | Mauvaise IP WAN liée, mauvaise IPv4 AdGuard, requête bloquée localement, DNS externe du navigateur |
| Tous les domaines échouent | Placeholders non remplacés, DNS amont injoignables, pare-feu, INI invalide |
| Contrôle disparu après reconnexion | IP publique WAN modifiée : réassociation / DDNS |
| Téléchargement ou page cassés | Filtrage trop large, domaine partagé, site lui-même défectueux |

### Avec nanoFirewall-Encore

Le pare-feu doit **autoriser les résolveurs IP** utilisés si vous souhaitez résoudre des domaines Internet. En mode `no_internet`, les résolutions externes peuvent être volontairement impossibles. Un filtrage DNS ne protège pas contre tous les accès IP directs ni les communications commencées avant le démarrage du résident.

## Références officielles

- [Créer un compte AdGuard DNS](https://adguard-dns.io/)
- [AdGuard DNS privé — IP liées](https://adguard-dns.io/kb/fr/private-dns/connect-devices/other-options/linked-ip/)
- [AdGuard DNS privé — IP dédiées](https://adguard-dns.io/kb/fr/private-dns/connect-devices/other-options/dedicated-ip/)
- [AdGuard DNS public](https://adguard-dns.io/fr/public-dns.html)
- [Control D — Unfiltered](https://docs.controld.com/docs/free-dns)
- [Politique nanoDNS-Encore](DNS_POLICY.fr.md)
