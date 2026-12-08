# nanoDNS Encore — migrate local installation to repository-managed updates

**Firmware 13.60 scope.** The manually installed ZIP creates the `local/nanodns` slot. Payload Manager deliberately does not associate it with the source-managed `repo/nanodns-encore@…` slot. Seeing **Install** is expected. [Guide français](PAYLOAD_MANAGER_MIGRATION.fr.md).

## Brand-new installation: skip the manual ZIP

Already using Payload Manager? Go straight to **Settings → Manage Sources → Add Source** and add `https://raw.githubusercontent.com/niakw/nanoDNS-Encore/main/payloads/payloads.json` (or its nanoFirewall mirror, **not both**). Refresh and **Install nanoDNS-Encore** from the shared catalog, producing `repo/nanodns-encore@…`. There is no `local/nanodns` step. On first startup, nanoDNS supplies `/data/nanodns/nanodns4096.ini` from its built-in default if no compatible profile exists, without overwriting existing files. Configure both PS5 DNS fields to `127.0.0.1` and verify one resident. [Full first-install guide](INSTALL.md).

## Safe autoload handover

1. **Back up** `/data/pldmgr/payloads/local/nanodns/nanodns.elf`, `/data/nanodns/nanodns4096.ini`, optional legacy `nanodns.ini`, and `/data/pldmgr/autoload.txt`. Retain the local ELF for rollback.
2. In **Payload Manager → Settings → Manage Sources → Add Source**, add **one** feed: `https://raw.githubusercontent.com/niakw/nanoDNS-Encore/main/payloads/payloads.json`. The equivalent mirror `https://raw.githubusercontent.com/niakw/nanoFIREWALL-Encore/main/payloads/payloads.json` lists the same two apps. **Do not add both**: source URL is part of the installed slot identity.
3. Refresh the catalog as necessary and check that its URL, version and SHA-256 checksum refer to the **latest official stable release ELF**, not a `-dev` candidate.
4. **Disable autoload for `local/nanodns`** and any other earlier nanoDNS entry. Changing autoload does not stop a resident already running.
5. On the catalog nanoDNS-Encore card select **Install**. **Do not launch it** while the existing local service is active: both would contend for port 53.
6. **Enable autoload only for the new `repo/nanodns-encore@…` slot.** Keep `local/nanodns` disabled, and avoid a nanoSUITE integration that loads the same DNS daemon.
7. **Power off fully and boot again normally.** Verify a single resident, correct preferred INI, loopback listener, local denials and permitted upstream replies in `/data/nanodns/nanodns.log`.
8. Only after successful verification, optionally delete the unused local slot in Payload Manager. **Preserve `/data/nanodns/`**: it contains shared settings and logs.

## Future updates and rollback

Use **Update** on the repository-managed card when a newer stable release is published. Payload Manager checks ID, source URL, version and checksum. It cannot update the old local slot through this feed. Do not start a second resident after replacing an active ELF; restart normally instead.

For rollback, disable repo autoload, re-enable **only** the backed-up local entry, then shut down and restart normally. Never move active slot directories manually over FTP.

The catalog may take time to reconcile across mirrors. DNS-only protection cannot guarantee complete WAN isolation, and these steps do not qualify other firmware or shutdown/rest behavior.
