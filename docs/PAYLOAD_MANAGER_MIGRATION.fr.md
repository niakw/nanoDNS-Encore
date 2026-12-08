# nanoDNS Encore — migration vers le catalogue et suivi des mises à jour

**Consoles sur firmware 13.60.** Le ZIP manuel installe `local/nanodns`. Payload Manager ne l'associe pas automatiquement à l'entrée du catalogue `repo/nanodns-encore@…`, d'où le bouton **Installer**. Seuls les slots `repo/` peuvent recevoir les mises à jour de la source.

## Première installation : inutile de copier le ZIP

Payload Manager est déjà installé ? Ouvre **Paramètres → Gérer les sources → Ajouter une source** et colle `https://raw.githubusercontent.com/niakw/nanoDNS-Encore/main/payloads/payloads.json` (ou son miroir nanoFirewall, **pas les deux**). Actualise et clique sur **Installer nanoDNS-Encore** : le slot est `repo/nanodns-encore@…`, sans passer par `local/nanodns`. Lors du premier lancement, nanoDNS peut créer `/data/nanodns/nanodns4096.ini` depuis son profil embarqué en l'absence de profil compatible, sans écraser les fichiers existants. Configure les deux DNS réseau sur `127.0.0.1` et vérifie une seule instance. [Guide complet](INSTALL.fr.md).

## Transfert sûr de l'autoload

1. **Sauvegarder** `/data/pldmgr/payloads/local/nanodns/nanodns.elf`, `/data/nanodns/nanodns4096.ini`, l'éventuel `/data/nanodns/nanodns.ini` et `/data/pldmgr/autoload.txt`. Conserver l'ELF local pour un retour arrière.
2. Ouvrir **Payload Manager → Paramètres → Gérer les sources → Ajouter une source** et coller **une seule URL** : `https://raw.githubusercontent.com/niakw/nanoDNS-Encore/main/payloads/payloads.json`. Le miroir `https://raw.githubusercontent.com/niakw/nanoFIREWALL-Encore/main/payloads/payloads.json` fournit aussi les deux applications, mais **ne doit pas être ajouté en plus** : l'URL de source fait partie de l'identité du slot.
3. Actualiser le catalogue si nécessaire. Vérifier la version affichée : il fournit maintenant **l'ELF de la release stable officielle**, pas un candidat CI `-dev`. Le téléchargement, la version et le checksum SHA-256 correspondent à l'asset GitHub publié.
4. Dans l'**autoload**, **désactiver `local/nanodns`** et toute autre ancienne entrée nanoDNS. Cela ne termine pas le résident déjà en mémoire.
5. Dans le catalogue, cliquer sur **Installer** pour nanoDNS-Encore. **Ne pas cliquer sur « Lancer »** tant que le nanoDNS local est encore actif : les deux se disputeraient le port DNS 53.
6. Dans l'**autoload**, activer **uniquement** le nouveau slot `repo/nanodns-encore@…`. Vérifier que `local/nanodns` est toujours désactivé et qu'aucune intégration nanoSUITE ne démarre le même service en doublon.
7. **Éteindre complètement puis redémarrer normalement**. Contrôler `/data/nanodns/nanodns.log` : une seule instance, `nanodns4096.ini`, écoute `127.0.0.1:53`, réponses bloquées et DNS amont autorisé.
8. **Uniquement après validation**, supprimer l'ancienne entrée `local/nanodns` dans Payload Manager si souhaité. **Conserver `/data/nanodns/`** : paramètres et journaux sont partagés.

## Mises à jour et retour arrière

Dans la fiche du payload **installé depuis la source**, le bouton **Mettre à jour** compare version et checksum à la dernière release stable. Une mise à jour remplace le slot `repo/`, pas `local/`. Ne pas remplacer un ELF actif puis lancer immédiatement une seconde instance : utiliser un arrêt et redémarrage normaux.

En cas de problème, désactiver l'autoload `repo/`, réactiver **seulement** l'ancien `local/nanodns` sauvegardé, éteindre puis rallumer normalement. Ne pas déplacer directement les dossiers de slots en FTP pendant l'exécution.

**Limites :** la synchronisation du catalogue peut être différée. Elle ne modifie pas la configuration DNS, ne rend pas les builds CI matériels validés et ne garantit pas l'isolation du trafic WAN hors DNS.
