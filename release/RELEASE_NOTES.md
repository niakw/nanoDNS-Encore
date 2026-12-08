# nanoDNS Encore v0.4-13.60.5 — stable release

**Standard GitHub Release · 8 December 2026 · firmware 13.60 target · By niakw · compared with v0.4-13.60.4**

## What's new since v0.4-13.60.4

### Resident boot and shutdown safety
- **Transient SceNet startup recovery:** retries temporary network/pool initialization failures without releasing the singleton resident; logs `DNS NOT_LISTENING` until DNS can actually listen.
- **Transient IPv4 socket recovery:** retries resource exhaustion, interrupted startup and temporarily unavailable bind addresses. A duplicate daemon owning UDP 53 (`EADDRINUSE`) or a permanently invalid bind still fails rather than claiming protection.
- **Honest native notification:** displayed only after the actual IPv4 DNS listener is active, including on successful recovery.
- **Safe SceNet teardown:** only calls `net_fini()` when network initialization succeeded. Prior exclusive instance locking, signal handling and bounded shutdown remain.
- **Distinct release identity:** the official `0.4-13.60.5` binary is separate from the user-tested `0.4-13.60.5-dev` candidate.

### Active policy and safeguards
- The **selected INI is the active policy**: explicit exceptions precede first-match overrides in file order. The embedded default is an installation/recovery template, not an extra hidden mandatory layer over the selected INI.
- Preferred `/data/nanodns/nanodns4096.ini`; legacy `nanodns.ini` only when the preferred profile is absent. Never merge or double-manage both profiles.
- Shipped configuration: **1719 rules**, **0 exceptions**, four UDP upstreams (Control D `76.76.2.0` / `76.76.10.0`, then AdGuard `94.140.14.140` / `94.140.14.141`). Each resolver has a 1500 ms timeout. A locally edited profile may differ, as in the 1718-rule hardware trace.
- Invalid individual INI lines are skipped, not treated as a reason to discard the entire configuration. Size/capacity overflows preserve accepted rules and prevent unsafe unmatched upstream forwarding; unreadable configurations enter an explicitly logged local-only DNS safeguard.
- DNS filtering is **not** a packet firewall, complete WAN isolation, or a guarantee against traffic before the payload starts.

### Payload Manager: real stable-release update tracking
- **Two-app Encore catalog**, with separate icons, hosted in both nanoDNS-Encore and nanoFIREWALL-Encore. The icon URL was revised to refresh stale icon cache.
- Important update-channel fix: the catalog fields Payload Manager actually installs from — **`url`, `version` and `checksum` — now reference the official stable GitHub release ELF**, not the latest development CI file on `main`.
- Both releases' published ELF asset SHA-256 digests are validated; missing/invalid digests fail closed. The separate `payloads/*.elf` files on `main` remain **development candidates** and never silently become official catalog updates.
- The two JSON catalogs reconcile periodically. **Add only one source**, not both mirrors.

## Hardware evidence — firmware 13.60, 8 December 2026

**0.4-13.60.5 DNS PATH: USER-TESTED.** The two submitted `0.4-13.60.5-dev` logs together show **61 observed A queries**, **57/57 protected requests answered locally with `0.0.0.0`** and **4/4 permitted requests answered through Control D**. Both IPv4 and IPv6 loopback listeners were active. The selected files contained **1719 and 1718 rules**, respectively, with zero exceptions. **No runtime failure is visible.**

**NOT USER-VALIDATED:** v0.4-13.60.5 shutdown completion, standby/resume, controller wake, forced SceNet/socket failure recovery, AAAA coverage, later-resolver failover, repeated power cycles, other firmware and the secondary console ELF. These are not established by the logs. Older versions have separate user-reported normal shutdown and subsequent power-on evidence, not proof for this build.

## Install: ZIP versus repository-managed updates

**FTP-ready ZIP:** `nanodns-13.60-v0.4-13.60.5-install.zip`. It contains exactly three files:

- `data/pldmgr/payloads/local/nanodns/nanodns.elf`
- `data/nanodns/nanodns4096.ini`
- `data/nanodns/link-payload-custom-repo.md`

Copy the `data/` tree into console root `/`, producing `/data/pldmgr/payloads/local/nanodns/nanodns.elf` and `/data/nanodns/nanodns4096.ini`. The ZIP is a **manual local installation**, not a repository-managed install.

**Repository source / updates:** Payload Manager → **Settings → Manage Sources → Add Source**, paste:

`https://raw.githubusercontent.com/niakw/nanoDNS-Encore/main/payloads/payloads.json`

This single feed also includes nanoFirewall-Encore; the Firewall repository's JSON is a mirror, not a second source to add.

**Move autoload safely from local to repository-managed:** back up the ELF, INI and `/data/pldmgr/autoload.txt`; disable `local/nanodns` autoload; choose **Install** on the stable catalog card **without launching a second resident**; enable autoload only for the newly created `repo/nanodns-encore@…` slot; power off and reboot normally; verify exactly one active DNS listener and the intended policy; only then optionally remove the unused local slot. Preserve `/data/nanodns/` settings and logs. A local slot cannot be automatically paired with a repo entry.

**Dedicated walkthrough:** [English migration/autoload guide](https://github.com/niakw/nanoDNS-Encore/blob/main/docs/PAYLOAD_MANAGER_MIGRATION.md) · [Guide français](https://github.com/niakw/nanoDNS-Encore/blob/main/docs/PAYLOAD_MANAGER_MIGRATION.fr.md).

Separate assets: `nanodns.elf`, `nanodns-ps4.elf`, `nanodns4096.ini`, `SHA256SUMS`, the ZIP and its checksum. Original work: [Drakmor/nanoDNS](https://github.com/drakmor/nanoDNS), GPL-3.0.

---

## Français — évolutions depuis v0.4-13.60.4

### Processus résident et démarrage
- En cas d'échec **transitoire** de l'initialisation SceNet/pool, l'instance unique réessaie sans annoncer faussement un DNS actif ; journal `DNS NOT_LISTENING` jusqu'à l'écoute réelle.
- Erreurs temporaires de socket IPv4 récupérables ; un conflit du port 53 (`EADDRINUSE`) ou une adresse définitivement incorrecte reste bloquant.
- Notification native envoyée **uniquement après la vraie mise en écoute IPv4**. Nettoyage SceNet seulement après une initialisation réussie.
- Numéro de version final `0.4-13.60.5` distinct du candidat `-dev` testé.

### Configuration et périmètre
- **INI sélectionné faisant autorité** : exceptions explicites d'abord, puis overrides ordonnés (première correspondance gagnante), sans couche supplémentaire obligatoire cachée.
- `nanodns4096.ini` prioritaire ; ancien `nanodns.ini` utilisé **uniquement s'il est absent**, sans fusion des deux. Profil distribué de **1719 règles**, **0 exception**, quatre résolveurs Control D/AdGuard. Une modification utilisateur peut réduire/augmenter les règles.
- Ligne INI incorrecte rejetée individuellement ; en cas de profil illisible ou de dépassement des limites, secours DNS local journalisé et absence de transmission non contrôlée des requêtes sans correspondance.
- Pas de garantie d'isolement WAN complet, de blocage des IP directes ou du trafic avant le payload.

### Catalogue et suivi officiel des mises à jour
- Catalogue commun à **deux applications** avec icônes et synchronisation des deux dépôts.
- **Correction du flux de mise à jour :** les vrais champs de Payload Manager (`url/version/checksum`) désignent désormais l'**ELF officiel de la dernière release stable**, sa version et son **SHA-256 GitHub**, au lieu d'un candidat CI `-dev`. Les ELF de développement restent séparés.
- Une seule source suffit, à renseigner dans **Paramètres → Gérer les sources → Ajouter une source** :

`https://raw.githubusercontent.com/niakw/nanoDNS-Encore/main/payloads/payloads.json`

### Tests sur console et transfert de l'autoload

Les journaux `0.4-13.60.5-dev` transmis le 8 décembre montrent **61 requêtes A**, **57/57 blocages locaux** et **4/4 résolutions autorisées** via Control D, les deux écoutes locales et aucune erreur runtime visible. Les profils chargés comptaient respectivement 1719 et 1718 règles.

**Non démontrés :** extinction, veille/réveil, rétablissement après panne SceNet forcée, AAAA, DNS secondaires, autres firmwares et endurance.

Pour obtenir les mises à jour du dépôt : **sauvegarder** l'ELF, les INI et `/data/pldmgr/autoload.txt` ; **désactiver `local/nanodns` dans l'autoload** ; installer nanoDNS-Encore depuis le catalogue **sans le lancer tant que l'ancien résident tourne** ; activer uniquement le nouveau slot `repo/nanodns-encore@…` dans l'autoload ; **éteindre puis rallumer normalement** ; vérifier le log avant de supprimer l'ancienne installation locale. Conserver `/data/nanodns/`.

**Guide complet :** [Migration locale vers dépôt et autoload](https://github.com/niakw/nanoDNS-Encore/blob/main/docs/PAYLOAD_MANAGER_MIGRATION.fr.md).

Le ZIP `nanodns-13.60-v0.4-13.60.5-install.zip` contient l'ELF, l'INI et le guide de source ; **ce ZIP reste une installation locale** et ne migre pas automatiquement l'autoload vers le dépôt.
