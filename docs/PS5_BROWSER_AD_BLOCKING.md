# PS5 browser ads and redirect loops — nanoDNS-Encore

**Optional DNS filtering guide for nanoDNS-Encore 0.4-13.60.5 and compatible builds.** We recommend registering a **[private AdGuard DNS account](https://adguard-dns.io/)** to manage ad/tracker filters and exclusions. This guide does not modify the 1,719 shipped protective rules or add a browser extension.

## 1. What DNS ad blocking can and cannot do

Third-party ad, tracking and redirect hostnames used by webpages in the built-in PS5 browser can sometimes be blocked by DNS. This may reduce certain ad popups and unwanted redirect loops, but cannot guarantee ad-free browsing, remove individual HTTPS page elements, fix every download button, stop same-domain ads, intercept direct-IP traffic or prevent cached/alternative-DNS bypasses. This is **not a full browser ad blocker**.

## 2. Recommended: create a private, controlled AdGuard DNS profile

1. Sign up at **https://adguard-dns.io/**. Configure your private DNS server's ad/tracker filters and allow/deny rules; available features and quotas depend on your plan.
2. Add a device or configuration representing your home console/network. In **Use DNS server addresses → Plain DNS server addresses**, obtain the **two IPv4 resolver addresses shown** for your configuration.
3. If the service uses a **linked residential public WAN IP**, associate your home public IP with the AdGuard account. Relink it after an ISP IP change or use supported DDNS. Shared WAN IPs may mean other devices share the same filtering identity. Dedicated exclusive IPs are a separate offering.
4. Substitute your **two actual IPv4 values** for both `x.x.x.x` placeholders below. The placeholders themselves are **invalid settings**.

**Private means account-controlled filtering, not automatically encrypted DNS.** The current nanoDNS-Encore upstream protocol is **unencrypted IPv4 UDP/53**, not DoH or DoT.

Official documentation: [Linked IPs](https://adguard-dns.io/kb/fr/private-dns/connect-devices/other-options/linked-ip/) · [Dedicated IPs](https://adguard-dns.io/kb/fr/private-dns/connect-devices/other-options/dedicated-ip/).

## 3. Recommended nanoDNS configuration

Back up and edit **only `[upstream]`** in the selected console file: **`/data/nanodns/nanodns4096.ini`**. If it is absent, nanoDNS instead uses the legacy **`/data/nanodns/nanodns.ini`**. Those profiles are never merged; preserve the remaining rules/sections.

```ini
[upstream]
# Private AdGuard: replace BOTH placeholders with your real account IPv4 addresses.
server=x.x.x.x
server=x.x.x.x

# Keep Control D unfiltered for availability fallback.
server=76.76.2.0
server=76.76.10.0

# Timeout per upstream attempt.
timeout_ms=1500
```

**Replace both `x.x.x.x` lines before starting nanoDNS.** Put all four `server=` lines in this order. The **two PS5 console network DNS fields stay `127.0.0.1`**, pointing to nanoDNS; provider IPs go **only** into its INI.

### How failover actually works

nanoDNS tries upstreams **in file order**. Network errors, timeouts, malformed replies, or DNS **SERVFAIL**/**REFUSED** allow trying the next server. **NXDOMAIN** and valid empty DNS answers are accepted responses and normally **do not** cause fallback.

**Availability trade-off:** Control D is explicitly **unfiltered**. If both AdGuard servers fail, DNS queries may resolve ad domains not locally blocked by nanoDNS. If AdGuard uses SERVFAIL or REFUSED as a blocking response, nanoDNS may also fail over. Where configurable, use **0.0.0.0**, **NXDOMAIN**, or a valid empty response for blocked domains. Strict always-on ad filtering needs filtered backup resolvers or no unfiltered backup, at the cost of availability during outages.

## 4. Public AdGuard DNS alternative

AdGuard also offers **public default ad/tracker filtering** DNS:

- **94.140.14.14**
- **94.140.15.15**

```ini
[upstream]
# Public AdGuard ad-filtering DNS.
server=94.140.14.14
server=94.140.15.15

# Unfiltered Control D backup.
server=76.76.2.0
server=76.76.10.0
timeout_ms=1500
```

This works without a customized account profile but provides less control. **Private AdGuard remains preferred**. The original shipped nanoDNS addresses **94.140.14.140** and **94.140.14.141** belong to AdGuard's **non-filtering** service, so they do not enable browser ad blocking.

Official addresses: [Public AdGuard DNS](https://adguard-dns.io/fr/public-dns.html) · [Control D Unfiltered](https://docs.controld.com/docs/free-dns).

## 5. Activate and troubleshoot

1. Back up the INI, replace **both placeholders**, and cleanly restart **one** nanoDNS resident. The INI is not dynamically reloaded for every query.
2. Check **`/data/nanodns/nanodns.log`** for the selected config path, upstreams, live **`127.0.0.1:53`** listener and no `config-load-failed` or `DEGRADED_LOCAL_ONLY`.
3. Use a domain **not blocked locally** and check the AdGuard dashboard's query log (if available). Local nanoDNS blocks are never forwarded upstream.
4. If pages stop working, review AdGuard blocked domains, then create narrowly scoped exceptions. Some ad/download problems originate with the website, not DNS.

| Symptom | Check |
| --- | --- |
| Ads persist | Same-domain advertisements, Control D fallback, browser bypass, cache, ineffective filter rules |
| No AdGuard dashboard queries | Wrong linked WAN IP, wrong AdGuard IPs, local nanoDNS block, alternative browser DNS |
| All domains fail | Unreplaced placeholders, invalid configuration, unreachable UDP/53, firewall |
| Filtering disappears on ISP IP change | Relink public WAN IP / DDNS |
| Websites or downloads break | Over-blocking or shared hosting domains |

With **nanoFirewall-Encore**, external DNS requests still require a firewall policy allowing the chosen upstream IPs. A strict `no_internet` policy intentionally prevents WAN resolution. DNS filtering is not packet-layer WAN isolation.

## Official references

- [Private AdGuard DNS](https://adguard-dns.io/)
- [AdGuard linked public IP](https://adguard-dns.io/kb/fr/private-dns/connect-devices/other-options/linked-ip/)
- [AdGuard dedicated IPs](https://adguard-dns.io/kb/fr/private-dns/connect-devices/other-options/dedicated-ip/)
- [AdGuard public filtered DNS](https://adguard-dns.io/fr/public-dns.html)
- [Control D Unfiltered](https://docs.controld.com/docs/free-dns)
- [nanoDNS DNS policy](DNS_POLICY.md)
