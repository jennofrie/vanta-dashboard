# VANTA — Product Requirements Document (v1.0, amended for 1.1)

**Owner:** JD Digital Systems · **Date:** 2026-12-09 · **Status:** Active
**Companion docs:** [Technical spec](./specs/2026-12-09-vanta-v1-technical-spec.md) ·
[1.1 spec](./specs/2026-12-10-vanta-1.1-edge-and-integrity.md) · [Roadmap](./ROADMAP.md) · [Original design spec](./specs/2026-05-27-vanta-visual-design.md)

---

## 1. Problem

Home and small-office networks now hold 20–80 devices: phones, laptops, smart TVs,
cameras, plugs, printers, NAS boxes. Most owners can't answer basic questions:

- *What is actually on my network right now?*
- *Which of these devices is exposing something dangerous?*
- *Did anything change that I should worry about?* (a new device, a new open port,
  the router's MAC changing)

Enterprise tools (ntopng, Zeek, commercial NDR) are too heavy. Consumer apps (Fing
and similar) are cloud-tied, subscription-gated, and opaque about what they send off
the machine.

## 2. Product vision

**VANTA turns the user's own LAN into a private, real-time security operations
center that runs entirely on their desktop.** It discovers every device, works out
what each one is, finds real weaknesses (risky exposures, unauthenticated services,
known-vulnerable versions, broken TLS), and raises a classified, de-duplicated
threat feed. It never sends a byte to the cloud on its own. The only outbound requests are ones
the user asks for: the CISA KEV download and alerts to their own webhook or ntfy endpoint.

### Principles

1. **Local-only by default.** No telemetry, no automatic cloud lookups, no accounts. User-initiated
   intelligence downloads and user-configured alert endpoints are the only exceptions (1.1).
2. **Honest data.** Every number on screen is real. If a designed field can't be
   measured, an honest real value goes behind the same visual element, and the label
   says what it is.
3. **Scope-locked.** Only the active interface's subnet is ever probed.
4. **Unprivileged by default.** Full value without root/admin. Deep scanning uses a
   user-installed `nmap` when it's present.
5. **Detection, not exploitation.** Read-only checks only: banners, unauthenticated
   version endpoints, certificate inspection.
6. **Design fidelity.** The approved VANTA visual design is preserved at 99%.

## 3. Users & jobs-to-be-done

| Persona | Job | Success signal |
|---|---|---|
| Security-conscious home owner | "Tell me when something new or dangerous shows up." | Gets one clear alert per real change; no alert storms |
| Home-lab / prosumer | "Inventory everything and show me what's exposed." | Accurate device identity, open ports, versions, CVEs |
| Small-office IT generalist | "Prove the network is clean; hand me a report." | Exportable HTML/CSV/JSON report; health score trend |

## 4. Competitive analysis (Dec 2026)

Researched to borrow *ideas*. Code from GPL/AGPL projects is never copied: VANTA is
proprietary.

| Project | License | Strength worth learning from | VANTA's answer |
|---|---|---|---|
| **NetAlertX** (formerly Pi.Alert) | GPL-3.0 | Plugin-style multi-source discovery, presence tracking, alert routing | Multi-source discovery (neighbor table + NetBIOS + mDNS + SSDP + rDNS) merged into one host model; presence sessions; native notifications |
| **Scanopy** (formerly NetVisor) | AGPL-3.0 | Service definitions kept as **data**, snapshots and diffs, topology export | Data-driven fingerprint and port-risk tables; scan history; report export |
| **Sniffnet** | MIT / Apache-2.0 | Polished Rust GUI, ships on all three OSes | Matching polish in Electron; Rust deliberately deferred (see §7) |
| **WatchYourLAN** | MIT | Simple presence history with retention | Presence sessions and uptime with configurable retention |
| **Leetha** | GPL-3.0 | **Evidence-scored fingerprinting** across many weak signals | Evidence-scored classifier with confidence and explainable evidence |
| **RustScan / Angry IP Scanner** | GPL | Fast sweep ergonomics | Concurrency-bounded connect scan with progress and cancel |

**Where VANTA leads:** a single native desktop app (no Docker, no server). Discovery,
fingerprinting, vulnerability checks, threat lifecycle and reporting in one place.
Zero network egress, and a designed SOC-grade UI.

## 5. Audit of the previous build (what was wrong)

The previous build marked all six phases "complete". An independent audit on
2026-12-09 found these defects, all fixed in v1.0:

**Build and supply chain**
1. `package-lock.json` out of sync, so `npm ci` failed.
2. `npm run typecheck` checked **zero files**: a solution-style `tsconfig` without `-b`.
3. 42 dependency advisories, including a **runtime** command-injection advisory in
   `systeminformation` and Electron 42 itself, which is now out of support.
4. `resources/` was git-ignored, so an app icon could never be committed.

**Discovery and scope**
5. Discovery only **read** the OS ARP cache. Quiet devices were never found, and
   `subnet.enumerateHosts` existed but was unused.
6. **Windows discovery was broken:** the `arp -a` regex required `(ip)` and colon
   MACs.
7. **Scope lock was not enforced.** ARP entries from Docker, VPN or other interfaces,
   plus broadcast and multicast MACs, were treated as devices and port-scanned.
8. Every device fired `NEW_DEVICE` on first launch (alert storm). Devices that dropped
   out of the ARP cache for one sweep flapped online/offline.

**Scanning**
9. A failed scan left `scanning: true` **forever**: no try/finally. The Scan button was
   then dead until restart.
10. `nmap -sV` scanned the default top-1000 ports instead of the already-known open
    ports. Hosts were scanned strictly one at a time.
11. Findings used ids like `EXPOSURE-22` that collided across hosts, giving
    **duplicate React keys** and mis-rendered rows.

**Threats and dashboard**
12. Events stored `time: "just now"` as a literal string. After a restart, months-old
    events still read "just now", and the forecast lumped every event into "today".
13. Persisted events were **not loaded at startup**: the Threats tab was empty until a
    new event fired.
14. `activeCount` counted every High/Critical event ever, so the health score
    penalty could never recover.

**UI honesty**
15. Leftover mock data: hard-coded nav badges ("6", "3"), a fake user identity, the
    "Upgrade to PRO" upsell, the inert "Run AI" button, a fake 8-row status list
    (Firewall, SIEM, DLP…), a fake Run Scan/Refresh on the dashboard, a mock Alerts
    view, a mock Network Activity radar, "WPA3" and "Awaiting pair" labels, and inert
    Disconnect/Manage/Connect buttons.

## 6. Requirements (v1.0)

Priorities: **P0** = must ship; **P1** = should ship; **P2** = roadmap.

### 6.1 Discovery & inventory
| ID | Requirement | Pri |
|---|---|---|
| D1 | Detect the active interface (the one routing to the default gateway) and derive its CIDR. Probe only that subnet, at most 1,024 addresses | P0 |
| D2 | Active, unprivileged sweep: a NetBIOS status query to every in-scope address, which also fills the OS neighbor table, then read the neighbor table | P0 |
| D3 | Cross-platform neighbor-table parsing: Linux `/proc/net/arp` (direct file read), macOS `arp -an`, Windows `arp -a` | P0 |
| D4 | Drop non-unicast, incomplete and out-of-subnet entries; include this host as a device | P0 |
| D5 | Liveness and latency: TCP connect probe (accept *or* refusal = alive), falling back to the system `ping` | P0 |
| D6 | Names from mDNS (incl. TXT model), NetBIOS, SSDP/UPnP description, and reverse DNS. Reverse DNS only when the resolver is on the LAN | P0 |
| D7 | Detect locally-administered (randomized) MACs and label them "Private address" | P0 |
| D8 | Evidence-scored classifier (OUI, mDNS, SSDP, hostname, ports, NetBIOS) with confidence and readable evidence | P0 |
| D9 | Presence hysteresis: offline only after N missed sweeps. Sessions are recorded, and 24 h uptime % is computed | P0 |
| D10 | User metadata per device: custom name, trusted flag, notes; forget a device | P0 |

### 6.2 Scanning & vulnerabilities
| ID | Requirement | Pri |
|---|---|---|
| S1 | On-demand and scheduled scans. Hosts scanned in parallel with progress and **cancel**. Never stuck | P0 |
| S2 | Port profiles: quick (34), standard (125), extended (1,113: ports 1–1024 plus common high service ports) | P0 |
| S3 | Banner and service identification without nmap: SSH, FTP, SMTP, POP3/IMAP, HTTP(S) Server and title, RTSP, MySQL, Redis, Memcached, MQTT, Docker API, Elasticsearch | P0 |
| S4 | Unauthenticated-access checks (read-only): Redis, Docker API, Elasticsearch, Memcached, MQTT anonymous, FTP anonymous | P0 |
| S5 | TLS checks: expired, expiring soon, or self-signed certificate; legacy TLS 1.0/1.1 accepted | P0 |
| S6 | `nmap -sV -oX` targeted at the known open ports only; XML parsed for product, version and CPE | P0 |
| S7 | Offline, curated CVE rules matched on product and version range, with real CVE ids and CVSS. Distro-backport caveat shown | P0 |
| S8 | Findings are stable per host/port, with first-seen age. Auto-resolved when absent on rescan | P0 |
| S9 | Scan new devices automatically (quick profile) | P1 |

### 6.3 Threat detection & alerting
| ID | Requirement | Pri |
|---|---|---|
| T1 | Events carry an id, timestamp, rule, host and status (open / acknowledged / resolved) | P0 |
| T2 | First sweep records one baseline event instead of N "new device" events | P0 |
| T3 | Rules: new device; stationary device offline (auto-resolves); IP change; gateway IP change; **gateway MAC change / ARP-spoof suspicion**; DNS resolver change; new open port; new finding (aggregated on a host's first scan) | P0 |
| T4 | De-duplication by fingerprint against open events, with a cooldown after resolution | P0 |
| T5 | Acknowledge, acknowledge-all, resolve. Acknowledging a new-device event trusts the device | P0 |
| T6 | Native OS notifications at or above a configurable severity, batched | P0 |
| T7 | Retention: events and history pruned after N days (default 90) | P0 |

### 6.4 UI (design-locked)
| ID | Requirement | Pri |
|---|---|---|
| U1 | **Zero mock data** in the shipped app. Every designed element is backed by real data or an honest substitution | P0 |
| U2 | Live nav badges; real identity block (OS user / host); deep-scan status card in place of the upsell | P0 |
| U3 | Global search (⌘K / Ctrl+K) across devices, events and findings | P0 |
| U4 | Device detail drawer: identity, evidence, ports, findings, presence, trust, rename, notes, forget | P0 |
| U5 | Finding detail: description, evidence, remediation, references | P0 |
| U6 | Network topology: multi-ring layout, self node, WAN node, Live / Path / Heatmap modes | P0 |
| U7 | Real Settings and Help views | P0 |
| U8 | Report export: HTML (self-contained), CSV (findings and devices), JSON (full) | P0 |

### 6.5 Platform, security & quality
| ID | Requirement | Pri |
|---|---|---|
| P1 | Electron 45 (supported major). SQLite persistence via built-in `node:sqlite` (no native addon). Migrates the legacy JSON store | P0 |
| P2 | Hardening: single instance; navigation, new-window and permission lockdown; IPC sender verification and argument validation; CSP | P0 |
| P3 | Graceful shutdown; structured local log file with rotation; renderer error boundary | P0 |
| P4 | Lint, strict typecheck (really runs), unit and integration tests, production build, Electron E2E suite in CI (agent offline) | P0 |
| P5 | App icon; electron-builder config for dmg / nsis / AppImage; CI on all three OSes | P1 |

## 7. Key decisions

### 7.1 Stay on Electron + TypeScript; no Tauri rewrite, no Rust core in v1.0
Options considered:

| Option | Gain | Cost / risk | Verdict |
|---|---|---|---|
| Pure TS/Electron (chosen) | Everything in §6 is achievable unprivileged in Node; one toolchain; testable everywhere | No raw-socket ARP or packet capture | ✅ v1.0 |
| Rust napi-rs addon | Speed, typing | Privileges still apply to the whole app; native ABI and signing per platform | ❌ |
| Rust sidecar (JSON over stdio) | Isolated, can be the only elevated part | Three per-platform binaries to build, sign and notarize | ⏭ Roadmap R1, *if* raw ARP or pcap becomes a requirement |
| Tauri 2 migration | Smaller bundle | System webviews render `oklch`/fonts differently, which breaks the 99% fidelity requirement; IPC rewrite | ❌ |

**Why:** privileges don't depend on language. Raw ARP needs `CAP_NET_RAW`, root
or Npcap whether it's written in Rust or anything else. Meanwhile the unprivileged
"prime the kernel's ARP cache" sweep finds almost everything raw ARP would.
*Analogy: you don't need to own the post office to learn who lives on your street.
Address a letter to every house, and the postman's delivery log shows you every
door that exists.*

The Rust-porting skill (`rust-anything`) suits porting pure functions, which already
have fixture tests in VANTA and gain nothing measurable from Rust. It is noted in the
roadmap for the sidecar, if that is ever built.

### 7.2 Offline CVE data is curated, not a 2 GB NVD mirror
A curated rule set of high-signal, well-known CVEs for software common on LANs
(OpenSSH, Dropbear, vsftpd, ProFTPD, Apache httpd, nginx, Exim, Samba, IIS, OpenSSL)
gives real CVE ids with zero network egress. An opt-in NVD feed import is on the
roadmap (R3). It needs an explicit user action because it is a download.

### 7.3 Storage: `node:sqlite`
Electron 45 bundles Node 24.23, which ships SQLite built in. That removes the blocked
`better-sqlite3` native dependency entirely.

## 8. Success metrics (measured locally, never transmitted)
- First full inventory in < 10 s on a /24 with ~30 devices.
- 0 alert storms: first launch produces 1 baseline event, not N.
- Standard-profile scan of 30 hosts in < 60 s without nmap.
- 0 mock values in the shipped renderer (`src/renderer/src/data.ts` removed).
- CI green on macOS, Windows and Linux.

## 9. Out of scope (v1.0)
Packet capture / passive DPI · scanning beyond the local subnet · active exploitation ·
cloud sync · multi-site agents · ML anomaly models.

---

Maintained by **JD Digital Systems**.

---

### Implementation notes (v1.0 as shipped)
- **S5:** an expired certificate is reported as **Medium**, not High. On a LAN it is a
  hygiene issue that trains users to click through warnings; it is not a direct
  exploit. Expiring-soon and self-signed are Low; legacy TLS 1.0/1.1 is Medium.
- **S4:** Memcached is confirmed by an unauthenticated `version` probe and reported as
  a port-exposure finding (Medium), since Memcached has no authentication by default.
- **Status:** every P0 requirement above is implemented and covered by unit,
  integration or E2E tests. See [CHANGELOG](../CHANGELOG.md) for the release notes.

