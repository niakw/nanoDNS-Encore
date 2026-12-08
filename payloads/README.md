# nanoDNS-Encore and nanoFirewall-Encore — custom Payload Manager catalog

Add **the direct JSON URL** to Settings → Manage Sources of itsPLK Payload Manager:

`https://raw.githubusercontent.com/niakw/nanoDNS-Encore/main/payloads/payloads.json`

The catalog lists both independently maintained Encore payloads and references an icon catalog `icons.json`. Both repositories also host their own copy of this shared JSON so either URL can be used as a single source. The root `payloads/` directory stores the latest successful CI-built `.elf` of the corresponding application; the CI ELF here is **not** an official release or evidence of hardware testing. Read each app's documentation and firmware qualifications before enabling autoload.

The ELF is synchronized by `.github/workflows/publish-payloads.yml` from the exact successful console CI run; successful build SHA and identity are checked. Do not manually replace the binary, and do not load both a stand-alone daemon and its nanoSUITE wrapper at the same time. The upstream project's credits are in `docs/CREDITS.md`.

## Automatic cross-repository catalog reconciliation

Both repositories run [`sync-payload-catalog.yml`](../.github/workflows/sync-payload-catalog.yml) on catalog changes, release events and a 15-minute reconciliation schedule. Each repository is authoritative for **its own** CI-built ELF entry (version, URL and SHA-256); the other entry is copied from the owning repository. This prevents either repository from publishing stale information about the other's binary. GitHub's scheduled runs may be delayed, so cross-repository propagation is **eventual**, not a synchronous transaction. No personal access token or manual cross-repository secret is required.

The shared JSON also contains `release_version`, `release_url` and `release_elf_url` for the latest verified stable GitHub release of **each** application. These fields are informational: the normal `url`, `version` and `checksum` still refer exclusively to the latest successful CI **development** ELF on `main`. Do not compare the CI checksum against an official release asset or assume a CI candidate has received hardware qualification. The two catalogs should converge to byte-for-byte identical JSON after reconciliation.
