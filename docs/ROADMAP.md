# VANTA Roadmap

Living plan for continuous improvement. Requirements live in the [PRD](./PRD.md);
the design of shipped work lives in [`docs/specs/`](./specs/).

## ✅ v1.0 — Production foundation (2026-12)
- Electron 45, `node:sqlite` store, dependency advisories cleared
- Active unprivileged discovery, enforced scope lock, cross-platform neighbor parsing
- NetBIOS / mDNS (TXT) / SSDP-UPnP / reverse-DNS identity; evidence-scored classifier
- Presence hysteresis + sessions + uptime
- Parallel, cancellable scans; service probes; unauthenticated-access + TLS checks;
  targeted `nmap -oX`; curated offline CVE rules
- Threat lifecycle (ack/resolve), de-dup, ARP-spoof & DNS-change rules, notifications
- Zero mock data; Settings, Help, search, device & finding drawers, report export
- Hardening (IPC sender validation, navigation/permission lockdown), logging
- App icon, Linux AppImage + deb, macOS dmg/zip, Windows NSIS; CI with an offline
  Electron E2E suite; unsigned installers on version tags

## ✅ v1.1 — Edge exposure & integrity (2026-12)
- Exposure view: read-only UPnP IGD / NAT-PMP audit (forwarded ports, external address, NAT type)
- LAN tripwires (decoy listeners) with touch and port-scan alerts
- ARP-conflict and DHCP-server-change rules; DHCP server shown per network
- CISA Known Exploited Vulnerabilities: KEV badges on findings, router-model advisories
- Webhook (HMAC) and ntfy integrations; tray background mode (former R2) and launch at login

## Next
| ID | Item | Why | Notes |
|---|---|---|---|
| R1 | **Rust privileged sidecar** (`vanta-probe`) for raw ARP sweep + passive ARP watch | Detect devices that ignore all unicast probes; continuous ARP-spoof detection | JSON over stdio behind `probes` interface; only the sidecar elevated; permissive crates only (nex/pnet, socket2); build matrix + signing. Candidate for the `rust-anything` porting workflow, verified against existing TS fixtures |
| R2 | ~~Tray / background monitoring mode~~ | Shipped in 1.1 | Linux launch-at-login remains (XDG autostart) |
| R3 | Opt-in NVD CVE feed import + EPSS | Broader CVE coverage, better ranking | KEV shipped in 1.1; next: CPE normalisation (recog), NVD 2.0 CPE-match index in SQLite, EPSS percentile |
| R4 | SNMP (read-only, user-supplied community) + LLDP neighbor topology | Real L2 topology for prosumer switches | `net-snmp` (MIT) |
| R5 | DHCP-lease import (router export / dnsmasq leases file) | Better names on locked-down devices | File-based, no router credentials stored |
| R6 | Scheduled report email-to-self via local mail client | Small-office compliance | `mailto:` handoff only, no SMTP creds |
| R7 | Code signing + notarization pipeline | Gatekeeper / SmartScreen trust | Requires Apple / Windows signing accounts |
| R8 | Localization | Wider audience | Strings already centralized per view |
| R9 | IPv6 visibility + rogue Router Advertisement detection | Devices and attacks invisible to IPv4-only sweeps | `ndp -an` / `ip -6 neigh` / `Get-NetNeighbor`; baseline v6 routers |
| R10 | Gateway and DNS integrity probes (opt-in) | NXDOMAIN hijack, DNS interception, TLS interception | `node:dns` Resolver, `node:tls`; list contacted hosts |
| R11 | Wi-Fi audit | Weak encryption, evil-twin access points | `systeminformation.wifiNetworks()`; OS location permission caveats |
| R12 | MQTT / Home Assistant discovery and a loopback Prometheus endpoint | Smart-home and homelab integration | Off by default |

## Principles for every roadmap item
Local-only · scope-locked · unprivileged by default · detection-only · honest data ·
design fidelity · tests for every pure function.
