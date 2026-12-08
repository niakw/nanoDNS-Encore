# nanoDNS-Encore and nanoFirewall-Encore — custom Payload Manager catalog

Add **the direct JSON URL** to Settings → Manage Sources of itsPLK Payload Manager:

`https://raw.githubusercontent.com/niakw/nanoDNS-Encore/main/payloads/payloads.json`

The catalog lists both independently maintained Encore payloads and references an icon catalog `icons.json`. Both repositories also host their own copy of this shared JSON so either URL can be used as a single source. The root `payloads/` directory stores the latest successful CI-built `.elf` of the corresponding application; the CI ELF here is **not** an official release or evidence of hardware testing. Read each app's documentation and firmware qualifications before enabling autoload.

The ELF is synchronized by `.github/workflows/publish-payloads.yml` from the exact successful console CI run; successful build SHA and identity are checked. Do not manually replace the binary, and do not load both a stand-alone daemon and its nanoSUITE wrapper at the same time. The upstream project's credits are in `docs/CREDITS.md`.
