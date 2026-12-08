# Safe installation — console firmware 13.60

**Latest Release 0.4-13.60.5:** user-tested DNS path on firmware 13.60, with 57/57 protected A requests blocked and 4/4 permitted A requests resolved in two logs. Shutdown/rest/wake remain unverified.

**Language:** English (default) | [Français](INSTALL.fr.md)

## Install with Payload Manager — recommended first installation

**If Payload Manager is already installed, add the catalog directly. There is no need to copy the ZIP or create a local payload first.**

1. Open **Payload Manager → Settings → Manage Sources → Add Source**.
2. Enter **`https://raw.githubusercontent.com/niakw/nanoDNS-Encore/main/payloads/payloads.json`**. The alternative mirror is `https://raw.githubusercontent.com/niakw/nanoFIREWALL-Encore/main/payloads/payloads.json`. Each source lists **both Encore apps**; **add only one URL**, not both.
3. Refresh the catalog, select **nanoDNS-Encore** (distinct from Drakmor's original nanoDNS 0.4) and choose **Install**. Payload Manager downloads the stable release ELF into a `repo/nanodns-encore@…` source-managed slot.
4. For a fresh install, launch **only one** nanoDNS resident. The ELF creates `/data/nanodns/nanodns4096.ini` from its built-in default when no compatible configuration exists; if the preferred file is absent but `nanodns.ini` is present, that older file is used instead. Existing files are not overwritten.
5. Configure **both DNS fields in the console network settings to `127.0.0.1`** once nanoDNS is installed, then verify the listener and rules in `/data/nanodns/nanodns.log`. If enabling autoload, select **only** the new `repo/nanodns-encore@…` entry.
6. If upgrading an existing nanoDNS installation, **disable its old autoload entry and stop the old resident before launching this one**; see the migration instructions below. Two DNS residents would compete for UDP port 53.

The catalog follows stable releases and SHA-256 checksums. **No manual FTP, local ELF or ZIP is required when Payload Manager can access the source.** If the source cannot be reached or the automatic first-install setup fails, use the [manual ZIP/FTP alternative](#manual-zip-installation-alternative). Do not relax network isolation solely to fetch a catalog.

## Manual ZIP installation (alternative)

**[Download the ready-to-place installation ZIP](https://github.com/niakw/nanoDNS-Encore/releases/download/v0.4-13.60.5/nanodns-13.60-v0.4-13.60.5-install.zip)** · [GitHub release and checksums](https://github.com/niakw/nanoDNS-Encore/releases/tag/v0.4-13.60.5)

The ZIP contains **exactly three files**, without an installer, autorun or any alteration to Payload Manager's autoload configuration:

```text
data/
├── pldmgr/payloads/local/nanodns/nanodns.elf
├── nanodns/nanodns4096.ini
└── nanodns/link-payload-custom-repo.md
```

These are the resulting **absolute console paths**:

- `/data/pldmgr/payloads/local/nanodns/nanodns.elf` — new independent console payload.
- `/data/nanodns/nanodns4096.ini` — 1719-rule / zero-exception / Control D + AdGuard release profile.

**Extract the ZIP on your computer, then FTP-copy the contents with `data/` mapped to the console filesystem root `/`.** Do not copy the `data/` folder *inside* `/data/` (which would create an incorrect `/data/data/` path). Create missing subdirectories if the FTP client does not do it automatically. A ZIP is **not** a self-installing payload.

The source of the archive is the **already-published ELF and INI from this precise release**, verified against its `SHA256SUMS`. The packaging workflow verifies the ZIP contents against those originals before publication. Do not use the original catalog entry's **Update** function.

## Repository-managed updates

The direct catalog installation described above creates a **repository-managed slot immediately**. A manual ZIP produces a **local** payload, not a repository-managed update slot. For source configuration, moving autoload to `repo/` without starting two DNS daemons, and rollback, follow [Payload Manager migration](PAYLOAD_MANAGER_MIGRATION.md) ([français](PAYLOAD_MANAGER_MIGRATION.fr.md)).

## Upgrade from Drakmor's original nanoDNS 0.4

**Follow these steps in order. The old and new versions may coexist on disk, but must never run or autoload together.**

1. **Back up first.** Keep your original catalog installation, typically `/data/pldmgr/payloads/repo/nanodns@e8cce5d1/nanoDNS_0.4.elf`, or copy it to your computer. Also back up `/data/nanodns/nanodns4096.ini` if present, the legacy `/data/nanodns/nanodns.ini`, and `/data/nanodns/nanodns.log`. Keep an external IPv4 **and** IPv6 router/firewall rule denying unrestricted console WAN access while preserving local FTP and loader access.
2. **Remove or disable the old payload in Payload Manager.** **Option A:** after backing it up, uninstall the original nanoDNS 0.4 through Payload Manager. **Option B (recommended while retaining a rollback option):** keep it installed but **disable its autoload**. If another autoloader launches the original nanoDNS, remove/disable that startup entry as well. Do **not** uninstall Payload Manager or unrelated payloads.
3. **Stop the currently running old process.** If the manager supports a safe stop operation, use its normal UI. Otherwise, **power the console off fully and start it again** with original nanoDNS autoload disabled. Avoid forced `SIGKILL` and never hot-swap a running executable. A disabled autoload entry does not itself stop an already-running process.
4. **Install directly through the catalog.** In **Settings → Manage Sources**, add `https://raw.githubusercontent.com/niakw/nanoDNS-Encore/main/payloads/payloads.json` (or its Firewall mirror; **never both**). Refresh and select **Install** for **nanoDNS-Encore**. The new payload lives in a `repo/nanodns-encore@…` slot; the manually copied ZIP and `local/nanodns` are optional fallback only. Do not overwrite the old original `repo/nanodns@e8cce5d1` folder.
5. **Confirm the new source-managed slot and profile.** Check that `/data/nanodns/nanodns4096.ini` is loaded or created at first start when no compatible INI exists; preserve any existing personalized `nanodns.ini`. Refresh the manager if the catalog card is missing.
6. **Replace autoload; do not append.** Once the original service has stopped, enable **only** `repo/nanodns-encore@…` and disable the older nanoDNS 0.4 entry in all loaders. For an intentional offline ZIP install only, use `local/nanodns`. Two instances would contend for UDP port 53.
7. **Verify DNS configuration and operation.** Both **console-side DNS fields** remain `127.0.0.1`. Only the installed `[upstream]` INI block uses `76.76.2.0`, `76.76.10.0`, `94.140.14.140`, `94.140.14.141` (Control D then AdGuard). Verify the new `/data/nanodns/nanodns.log` for the listener, **`1719 rule(s)`**, **`0 exception(s)`**, expected local denials and permitted DNS lookups when external network access is intentionally allowed.
8. **Test system lifecycle.** Follow the [hardware validation checklist](TEST_PLAN.md): normal power-off, cold start, controller wake, rest/resume, and no duplicate launch. A first **user-tested 13.60** shutdown/power-on cycle passed without the previously reported issue; repeated cycles and rest/resume still need tests.

**Rollback:** disable or remove the new local autoload entry, shut down cleanly, restore the old INI and original ELF (or re-enable the backed-up original repo entry) and set **only the original nanoDNS** to autoload. Keep the previous/current logs for diagnosis.

## First-time installation (no existing nanoDNS)

**Use the JSON source directly if Payload Manager is present**, as described at the [start of this guide](#install-with-payload-manager--recommended-first-installation). No ZIP/local installation is needed. The standalone ELF provides its default INI when necessary. Configure both console DNS slots to `127.0.0.1`, check the log, and activate only the appropriate `repo/nanodns-encore@…` entry if choosing autoload. If no catalog source is available, the manual ZIP/FTP option above remains supported. Follow the [hardware validation checklist](TEST_PLAN.md).

## Recommended launcher and autoload order

For automatic startup, use **[WebKit Autoloader](https://github.com/itsPLK/ps5-webkit-autoloader)** with **[Payload Manager](https://github.com/itsPLK/ps5-payload-manager)**. WebKit Autoloader supports firmware 3.00–13.60 and can start Payload Manager; Payload Manager then owns the local payload Autoload list.

For nanoDNS by itself, enable **`repo/nanodns-encore@…`** in Payload Manager (`local/nanodns` only if deliberately installed manually via ZIP). If nanoFirewall-Encore is also installed, keep nanoDNS second **after nanoFirewall's hardware gate authorizes automatic startup**:

```text
repo/nanofirewall-encore@…
!1000
repo/nanodns-encore@…
```

nanoFirewall is preferred first because its packet/routing policy should be established before the DNS companion. The projects remain independent, and nanoDNS must still work when nanoFirewall is absent. Avoid duplicate startup entries across Payload Manager and a separate WebKit Autoloader `autoload.txt`.

## Upstream DNS configuration

Only **permitted** names are sent to the four ordered non-filtering upstreams; these are **not** the DNS addresses configured on the console:

```ini
[upstream]
server=76.76.2.0
server=76.76.10.0
server=94.140.14.140
server=94.140.14.141
timeout_ms=1500
```

The timeout is per upstream (up to six seconds of response waiting across the four attempts).

The runtime's DNS upstream transport is still unencrypted UDP. The new ELF does not overwrite an existing INI: the ZIP deliberately includes the new INI to avoid mixing the new binary with the old policy.

## Safety, limitations and credits

- nanoDNS is a DNS filter, **not** a firewall. IP-direct communication, cached IPs, different/encrypted DNS resolvers, TCP DNS, unknown hostnames, and pre-payload network traffic are outside its guarantee. Require an independent router/firewall deny rule for strict WAN isolation.
- Do not test filtering by opening blocked platform services or firmware-update features.
- On firmware 13.60, a **user shutdown/power-on test passed**, but repeated tests, rest mode and full controller wake behavior still need independent verification; other firmware remains unvalidated.
- The user-provided original catalog path is an example of an existing installation; do not assume that hash or folder name is identical on every console.
- **Source and license:** [Drakmor](https://github.com/drakmor/nanoDNS), GPL-3.0; [community blocklist](https://github.com/niakw/nanodns-console-blocklist); [independent nanoDNS 13.60](https://github.com/niakw/nanoDNS-Encore).

See [security](../SECURITY.md), [DNS policy](DNS_POLICY.md), and [test plan](TEST_PLAN.md).
