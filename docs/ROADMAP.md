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

## Next
| ID | Item | Why | Notes |
|---|---|---|---|
| R1 | **Rust privileged sidecar** (`vanta-probe`) for raw ARP sweep + passive ARP watch | Detect devices that ignore all unicast probes; continuous ARP-spoof detection | JSON over stdio behind `probes` interface; only the sidecar elevated; permissive crates only (nex/pnet, socket2); build matrix + signing. Candidate for the `rust-anything` porting workflow, verified against existing TS fixtures |
| R2 | Tray / background monitoring mode | Alerts while the window is closed | Needs tray icon assets per OS |
| R3 | Opt-in NVD CVE feed import | Broader CVE coverage | Explicit user-initiated download only; CPE-match index in SQLite |
| R4 | SNMP (read-only, user-supplied community) + LLDP neighbor topology | Real L2 topology for prosumer switches | `net-snmp` (MIT) |
| R5 | DHCP-lease import (router export / dnsmasq leases file) | Better names on locked-down devices | File-based, no router credentials stored |
| R6 | Scheduled report email-to-self via local mail client | Small-office compliance | `mailto:` handoff only, no SMTP creds |
| R7 | Code signing + notarization pipeline | Gatekeeper / SmartScreen trust | Requires Apple / Windows signing accounts |
| R8 | Localization | Wider audience | Strings already centralized per view |

## Principles for every roadmap item
Local-only · scope-locked · unprivileged by default · detection-only · honest data ·
design fidelity · tests for every pure function.
