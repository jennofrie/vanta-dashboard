<div align="center">

# 🛡️ VANTA

### Local Network Security Monitor

**Turn your own network into a live security operations center — right from your desktop.**

[![Status](https://img.shields.io/badge/release-v1.0.0-2ea043?style=for-the-badge)](./CHANGELOG.md)
[![Electron](https://img.shields.io/badge/Electron-2B2E3A?style=for-the-badge&logo=electron&logoColor=9FEAF9)](https://www.electronjs.org/)
[![React](https://img.shields.io/badge/React-20232A?style=for-the-badge&logo=react&logoColor=61DAFB)](https://react.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?style=for-the-badge&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Vite](https://img.shields.io/badge/Vite-646CFF?style=for-the-badge&logo=vite&logoColor=white)](https://vite.dev/)

![Platform](https://img.shields.io/badge/platform-macOS%20·%20Windows%20·%20Linux-555?style=flat-square)
![License](https://img.shields.io/badge/license-Proprietary-critical?style=flat-square)
![Runs locally](https://img.shields.io/badge/data-100%25%20local%20·%20no%20cloud-2ea043?style=flat-square)

<br/>

<img src="docs/assets/preview-dashboard.png" alt="VANTA security operations dashboard" width="860"/>

<sub><i>Design reference. The shipped app renders this exact design from live LAN data, with no mock values.</i></sub>

</div>

---

## What is VANTA?

**VANTA is a cross-platform desktop app that turns your home or office LAN into a real-time security operations center.** It discovers every device on your network, scans them for known vulnerabilities, maps your topology as it changes, and classifies suspicious activity into an actionable threat feed.

Everything runs **locally**. An on-device agent does the network work, while a sandboxed UI renders it. **No cloud, no telemetry.** Data only leaves your machine if you ask: downloading CISA's exploited-vulnerability catalog, or sending alerts to a webhook or ntfy URL you enter. VANTA only ever inspects the local subnet you're connected to, and performs **detection only**: it never exploits or alters your devices, and its router audit is read-only.

> In one line: **see every device, every weakness, and every anomaly on your own network — without sending a single byte to the cloud.**

---

## ✨ Features

| | Capability | What it does |
|---|---|---|
| 🖥️ | **Dashboard** | Security-health gauge, live interface throughput, at-risk systems, a 15-day threat trend with a 7-day-mean forecast, and an activity radar |
| 📡 | **Devices** | Active, unprivileged discovery (ARP priming, NetBIOS, mDNS/TXT, SSDP/UPnP, LAN reverse DNS, offline OUI). Each device gets an evidence-scored type, presence history and 24 h uptime, plus trust/rename/notes |
| 🌐 | **Network** | Live topology rings around the gateway with a WAN uplink, path view and a risk heatmap |
| 🛰️ | **Exposure** *(new in 1.1)* | Read-only router audit (UPnP IGD + NAT-PMP): every port your router forwards from the internet, the device behind it and whether it is risky, plus your external address and NAT type (public, carrier-grade, double NAT). New mappings raise alerts |
| 🪤 | **Tripwires** *(new in 1.1)* | Optional decoy ports on this computer. Any device on your LAN that connects is probing your network: one touch is High, three ports in a minute is a Critical port-scan alert |
| 🐞 | **Vulnerabilities** | Parallel, cancellable scans in three profiles. Read-only service probes, unauthenticated-access checks (Redis, Docker API, Elasticsearch, MQTT, FTP), TLS checks, optional `nmap -sV`, and curated offline CVE rules with CVSS. **CISA Known Exploited Vulnerabilities** badges flag what attackers are actively using *(1.1)* |
| 🚨 | **Threats & Alerts** | A de-duplicated event feed with an open → acknowledged → resolved lifecycle. Rules cover new devices, gateway MAC changes, **ARP spoofing of any device** and **DHCP server changes** *(1.1)*, DNS hijack, new open ports, new findings, new port mappings and tripwire hits, with native notifications |
| 📣 | **Integrations** *(new in 1.1)* | Webhook (JSON, optional HMAC signature) and ntfy push alerts above a chosen severity. **Background mode** keeps monitoring from the tray with the window closed |
| ⚙️ | **Settings & reports** | Sweep cadence, discovery sources, scan profile and auto-scan, router audit interval, tripwire ports, intelligence, integrations, notification threshold, retention. HTML/CSV/JSON report export |

---

## 🖼️ Screens

<div align="center">

| Network Topology | Vulnerabilities |
|:---:|:---:|
| <img src="docs/assets/preview-network.png" alt="Network topology" width="420"/> | <img src="docs/assets/preview-vulnerabilities.png" alt="Vulnerabilities" width="420"/> |

| Live Threat Feed |
|:---:|
| <img src="docs/assets/preview-threats.png" alt="Live threat feed" width="860"/> |

</div>

---

## 🧭 Architecture

A two-process Electron app: a **sandboxed React renderer** (pure UI) talks through a **typed `contextBridge`** to a **privileged main-process agent** that does all the network work. See [ARCHITECTURE.md](./ARCHITECTURE.md) for detail.

```mermaid
flowchart TB
    subgraph R["🖥️  Renderer — React UI (sandboxed)"]
        UI["VantaProvider → 9 views + drawers"]
    end
    subgraph P["🔌  Preload — typed contextBridge"]
        API["window.vanta.*"]
    end
    subgraph M["⚙️  Main Process — Agent"]
        LOOP["loops"] --> SW["network/sweep<br/>(discovery + identity)"]
        SW --> REG["network registry"]
        SW --> RULES["threats/rules"]
        SC["scan/scanner<br/>(probes · TLS · nmap · CVE)"] --> RULES
        RULES --> ENG["threats/engine<br/>(de-dup · lifecycle)"]
        ENG --> ST[("SQLite<br/>node:sqlite")]
        SW --> ST
        SC --> ST
    end

    UI <-->|invoke / push| API
    API <-->|IPC, sender-checked| LOOP
```

---

## 🛠️ Tech stack

- **Desktop shell:** Electron · `electron-vite` · `electron-builder`
- **UI:** React 19 · TypeScript · Vite
- **Agent:** TypeScript on Node 24. Uses `node:sqlite` (no native addons), `systeminformation`, `bonjour-service`, `oui-data`, and optional `nmap`
- **Quality:** strict TypeScript, ESLint, 233 Vitest unit/integration tests (agent + renderer), a Playwright Electron E2E suite, and GitHub Actions CI

---

## 🚀 Getting started

> Requires **Node.js 22.13+** (24 recommended) and **npm**. Optional: install **`nmap`** for deeper service/version detection. Built-in probes already identify the common services, so the app is fully functional without it.

```bash
git clone https://github.com/jennofrie/vanta-dashboard.git
cd vanta-dashboard
npm install      # install dependencies
npm run dev      # launch the app (HMR)
npm run build    # type-check and build
npm test         # unit + integration tests
npm run e2e      # end-to-end: boots the built app (agent offline) via Playwright
npm run package  # installers: .dmg/.zip (macOS), NSIS .exe (Windows), AppImage/.deb (Linux)
```

---

## 🗺️ Roadmap

- [x] Approved design spec + implementation plan
- [x] Project scaffold & docs
- [x] **Phase 1** — Electron shell + 99% UI port
- [x] **Phase 2** — Agent core (discovery, store, scheduler) → live **Devices**
- [x] **Phase 3** — Network **Topology** from real hosts
- [x] **Phase 4** — **Vulnerabilities** (port scan + exposure findings)
- [x] **Phase 5** — **Threats** rule engine (live feed + persistent store)
- [x] **Phase 6** — Dashboard wiring + cross-platform installers
- [x] **v1.0.0** — production rebuild: active discovery and identity, service/TLS/CVE scanning, threat lifecycle and ARP-spoof detection, SQLite, zero mock data, hardening, CI + E2E
- [x] **v1.1.0** — Exposure view (router edge audit), LAN tripwires, ARP-conflict and DHCP-change rules, CISA KEV intelligence, webhook/ntfy integrations, tray background mode

What's next lives in [docs/ROADMAP.md](./docs/ROADMAP.md). The first item is an optional
elevated Rust sidecar for raw ARP. Requirements are in [docs/PRD.md](./docs/PRD.md), and the
release notes in [CHANGELOG.md](./CHANGELOG.md).

---

## 🔒 Security & responsible use

VANTA scans **only the local subnet of your active interface** (capped at the 1,024 addresses around you) and never reaches beyond it. Use it only on networks you own or are explicitly authorized to monitor. It performs **detection and classification only** — no exploitation, no telemetry, no cloud. Full policy in [SECURITY.md](./SECURITY.md).

---

## 📄 License

Proprietary. © 2026 **JD Digital Systems**. All rights reserved.

<div align="center">
<sub>Designed & built by <b>JD Digital Systems</b></sub>
</div>
