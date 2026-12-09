# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims to
follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.1.0] — 2026-12-10

Edge exposure, tripwires, network integrity and threat intelligence. Design spec:
[`docs/specs/2026-12-10-vanta-1.1-edge-and-integrity.md`](./docs/specs/2026-12-10-vanta-1.1-edge-and-integrity.md).

### Added
- **Exposure view and router edge audit:** read-only UPnP IGD and NAT-PMP queries list
  every port your router forwards from the internet, with:
  - the device behind each mapping and a risk flag;
  - the external address and NAT type (public, carrier-grade, double NAT).

  New mappings raise `UPNP_MAPPING` alerts; risky ones are High even on the first audit.
  A changed public address is logged. VANTA never adds or removes mappings.
- **LAN tripwires (opt-in):** decoy listeners on this computer (default 1433, 2323, 3389,
  5900, 8081, 9200).
  - Any LAN connection raises `CANARY_TOUCH` (High); three ports in a minute raise
    `CANARY_SCAN` (Critical).
  - Per-device ignore toggle for monitoring tools you run.
  - Busy ports are skipped, and VANTA never reports its own decoys when scanning this computer.
- **Integrity rules:** `ARP_CONFLICT` when a device answers for another known device's
  address (ARP spoofing), and `DHCP_SERVER_CHANGE` when this computer's lease comes from
  a different DHCP server (rogue DHCP). The DHCP server is detected on macOS, Linux
  (NetworkManager) and Windows and shown in the Exposure view.
- **Known Exploited Vulnerabilities:** one-click download of CISA's catalog.
  - CVE findings that attackers actively exploit get a KEV badge, sort first, have an
    "Exploited" filter and show CISA's required action.
  - The router's model is matched against the catalog (vendor plus model number) and
    shown as router advisories, with a `ROUTER_ADVISORY` alert.
- **Integrations (opt-in):** webhook (JSON, optional HMAC-SHA256 signature) and ntfy push
  notifications for new alerts above a chosen severity, with a test button.
- **Background mode:** keep monitoring from the tray / menu bar with the window closed;
  launch at login on macOS and Windows.
- Help topics for every new feature; 42 new tests (233 total) and new E2E checks.

### Changed
- Network info includes the DHCP server; settings gain `edge`, `canary`, `integrations`
  and `background` sections (older stored settings get defaults).
- "Clear all data" keeps the downloaded KEV catalog (reference data, not your data).
- The agent guide is now the vendor-neutral `AGENTS.md`. The original design spec moved
  to `docs/specs/`, and the completed phase-by-phase plans were removed.

## [1.0.0] — 2026-12-09

A production rebuild of the agent and a full wiring of the UI. The design is unchanged;
every value on screen now comes from the user's own network.

### Added
- **Discovery & identity:** active, unprivileged sweeps of the active interface's subnet
  (capped at 1,024 addresses).
  - NetBIOS ARP priming and names; mDNS with TXT records; SSDP plus UPnP descriptions
    (same-IP only); reverse DNS through a LAN resolver only.
  - Offline OUI vendors with private-MAC detection.
  - Evidence-scored classifier (14 device classes) with the evidence shown per device.
  - TCP-knock then ICMP liveness with RTT; presence hysteresis, sessions and 24 h uptime.
- **Network identity registry:** networks are keyed by `ssid|cidr|gateway`. Switching
  networks re-baselines cleanly, while a changed gateway MAC on a known network raises
  **GATEWAY_MAC_CHANGE** (ARP-spoof suspicion). Devices from other networks are hidden.
- **Scanning:**
  - Quick / Standard / Extended profiles (34 / 125 / 1,113 ports); 4 hosts in parallel;
    cancellable, with interrupted hosts never persisted.
  - Read-only service probes: SSH, FTP, SMTP/POP/IMAP, HTTP(S), RTSP, MySQL, Redis,
    Memcached, MQTT, Docker API, Elasticsearch.
  - Unauthenticated-access checks.
  - TLS: expired, expiring soon, self-signed, and legacy TLS 1.0/1.1 accepted.
  - `nmap -sV` XML on open ports only.
  - Curated offline CVE rules with CVSS and a distro-backport caveat.
  - EOL PHP detection; per-host security score.
- **Threat engine:**
  - Rules: baseline, network change, new device, stationary device offline, IP change,
    gateway IP/MAC change, DNS change, new open port, new finding, host findings.
  - De-duplication by fingerprint, with a 30-minute cooldown after resolution.
  - open → acknowledged → resolved lifecycle. Acknowledging a new device trusts it.
  - Batched native notifications above a configurable severity.
- **UI, zero mock data:**
  - Settings and Help views; device drawer (rename, trust, notes, presence, ports, findings,
    forget, scan) and finding drawer.
  - Ctrl/⌘K search across devices, findings and alerts; real sidebar badges.
  - Network Live / Path / Heatmap modes; activity radar; scan progress and cancel.
  - Severity trend versus the last scan; HTML/CSV/JSON report export.
- **Storage:** `node:sqlite` (WAL) with migrations, replacing the JSON store. Any
  `vanta-state.json` is imported once.
- **Packaging:** app icon rendered from the in-app brand mark; macOS dmg/zip (hardened
  runtime), Windows NSIS, Linux AppImage + deb. Renderer-only packages are bundled, so
  the asar is 7.8 MB.
- **Quality:**
  - 191 unit/integration tests (agent + renderer), plus an Electron E2E suite
    (`npm run e2e`) that runs with the agent offline.
  - GitHub Actions CI runs typecheck, lint, unit and E2E; version tags build installers.

### Changed
- Electron 45 (Node 24), React 19, TypeScript 6, Vitest 4.
- "AI Threat Forecast" is a 15-day series with a trailing 7-day-mean projection and a
  coverage-based confidence. Its y-axis scales to the data.
- Expired TLS certificates are rated Medium (hygiene, not a direct exploit).

### Fixed
Found by an independent review before release; each has a regression test that fails
on the previous code.
- **Scope lock:** a scan could use the previous network's subnet if the machine changed
  networks between sweeps. Scans now re-verify the interface, IP, gateway and gateway MAC;
  each host is re-checked; and a network change cancels a running scan.
- **Scope lock:** with a full-tunnel VPN, the tunnel's subnet (a remote network) could be
  selected. VPN, tunnel, container and VM interfaces are no longer eligible, including
  Windows adapter names. Windows' "Local Area Connection" is no longer mistaken for
  loopback.
- "Clear data" or "Forget" during a sweep no longer restores the cleared hosts and their
  notes. During a scan, it no longer leaves orphaned findings and alerts.
- A UPnP device trickling its description could stall discovery indefinitely; the fetch
  now has an overall deadline.
- Acknowledging a gateway MAC change now accepts the new MAC even when the network was
  first seen without a known gateway MAC.
- Retention pruning no longer deletes *acknowledged* alerts, which caused persistent
  conditions to alert again.
- Reverse DNS no longer falls back to a private resolver outside the LAN, such as a VPN's DNS.
- NetBIOS discovery can no longer hang if its UDP socket fails to bind.
- Gateway detection on Linux systems without the `ip` binary (reads `/proc/net/route`).
- The CSP blocked inlined font subsets; assets are no longer inlined.
- Anomalies sparkline now counts only Critical/High, non-informational events, matching
  its label.

### Security
- Every IPC handler checks the sender frame origin. The agent validates and sanitises
  all arguments.
- Single-instance lock. Navigation, redirects, webviews and permission requests are denied.
  Only allowlisted documentation links open, and they open in the system browser.
- The MQTT probe ends its session with a clean DISCONNECT.
- Build toolchain: `tar` forced to 8.x via `overrides` (electron-builder still pins 7.x),
  clearing the high-severity node-tar advisories. The shipped app has no known advisories.
- HTML-escaped reports; CSV formula-injection guard.
- Rotating local log; uncaught errors are logged, never swallowed.

### Removed
- `better-sqlite3`, the JSON store, the v0 agent modules and every renderer mock dataset.

## [0.1.0] — pre-release phases

### Added — Phase 6: Dashboard wiring + packaging (complete)
- **Dashboard** fully live: composite health score (0–100 from vuln penalties + active
  threats) drives the animated gauge; **Threat Trend** chart backed by a 15-day rolling
  event-count baseline (renamed from "AI Threat Forecast" — honest, no ML model);
  Connected Systems table from real discovered devices + scan findings; network metrics
  (RX/TX Mb/s + device count); live insight callout.
- **Vendored fonts** — Space Grotesk + JetBrains Mono bundled via `@fontsource`; the
  Google Fonts `<link>` is removed. Dashboard renders correctly **offline**.
- **Renderer CSP** — `Content-Security-Policy` meta tag (`self`-only, `unsafe-inline`
  for inline styles). Closes the last open security gap in the renderer sandbox.
- **electron-builder** — `electron-builder.yml` configured for `.dmg` (macOS arm64 +
  x64), `.nsis`/`.exe` (Windows x64/ia32), `.AppImage` (Linux x64). First successful
  packaging run: `VANTA-0.1.0-arm64.dmg` (115 MB) + `VANTA-0.1.0.dmg` (123 MB),
  auto-signed with Apple Developer certificate. App is now a distributable installer.
- Quality: lint + typecheck clean, 75 tests passing, build + Electron boot verified.

### Added — Phase 5: Threats rule engine + persistent store (complete)
- Pure, DI-testable threat rule engine (`applyRules`) with 5 rules: **NEW_DEVICE**,
  **DEVICE_OFFLINE**, **RISKY_EXPOSURE** (new exposure finding), **NEW_OPEN_PORT**,
  **GATEWAY_CHANGE**. Fires on every discovery cycle and on-demand scan completion.
- `JsonFileStore` — JSON-backed persistent store (`userData/vanta-state.json`) that
  survives app restarts; implements the `Store` interface (host state, delta snapshots,
  threat events, last gateway IP). Replaces `InMemoryStore` in the agent. SQLite
  (`better-sqlite3`) deferred: cannot compile for Electron 42 / Node 24.15.0 (V8 ext
  API change; upstream PR #1475 pending merge). `JsonFileStore` will be swapped for
  `SqliteStore` when the fix lands with zero consumer changes.
- `vanta:threats` IPC: push channel + `vanta:threats:current` on-demand handler.
  `useThreats` hook; live **Threats** tab feed; real **Anomalies** count on the Network
  tab (Critical + High active events, replacing the offline-count placeholder).
- Quality: lint + typecheck + 69 tests + build + 0 vulns + Electron boot verified.

### Added — Phase 4: Vulnerabilities — port scan + findings (complete)
- On-demand vulnerability scan (the Vulnerabilities tab's **Run Scan** button): a
  concurrency-limited pure-Node TCP **connect** scan over discovered hosts, enriched
  with `nmap -sV` service/version detection when nmap is on PATH. Bounded common-port
  list, connect-scan only, no privilege — safe self-assessment on your own LAN.
- **Local-only by design** (per decision): no `nmap --script vulners`, no online
  lookups, nothing leaves your machine. Findings are honest **port-exposure** entries
  (`EXPOSURE-<port>`, severity from a curated port-risk table) — never fabricated CVE
  ids. Real CVE-IDs are deferred to a future offline CVE-DB phase.
- Vulnerabilities tab wired to live findings: computed severity stat cards, severity
  filter, sortable findings table, scanning/empty states, and an nmap-availability hint.
- Scan severity now drives the **topology** `warn`/`red` node states, and the Network
  node-detail panel shows each host's real **open ports** (the Phase 3 deferrals).
- `scan` IPC (`run`/`current`/`subscribe`) + `useScan` hook; pure, unit-tested engine
  (port scan, nmap parser, orchestrator, port-risk findings).
- Quality: lint + typecheck clean, 56 tests passing, build + Electron boot verified;
  real `nmap -sV` output confirmed to match the parser.

### Added — Phase 3: Network topology from real hosts (complete)
- Live **Network** tab: a gateway-rooted radial topology built from the real device
  stream via a pure `buildTopology()` (gateway centre, hosts on a ring, star edges,
  presence-based node state — `ok` online / `warn` offline; risk-driven `red` deferred
  to later phases). Clickable nodes populate a detail panel with real fields
  (Status / Reachability / Vendor / Type); per-host latency + open ports come later.
- Interface throughput: a `stats` IPC backed by `systeminformation.networkStats()`
  (this host's interface — honest substitution) with a rolling history; drives the
  live Ingress/Egress cards + sparklines. Devices/Anomalies cards from the live list.
- Replaced the prototype's fabricated stat-card trend deltas with honest descriptors.
- `useTopology` + `useNetStats` hooks; `Device.vendor` surfaced over IPC.
- Quality: lint + typecheck clean, 44 tests passing, build + Electron boot verified.

### Added — Phase 2: Agent core & live Devices (complete)
- Privileged discovery agent in the Electron main process (`src/main/agent/`), built
  as small single-purpose, dependency-injected modules: `subnet` (CIDR + bounded /24
  host enumeration), `vendor` (offline MAC→manufacturer via `oui-data`), `classify`
  (service/vendor/hostname → device class + icon), `store` (`Store` interface +
  `InMemoryStore`, swappable for SQLite later), `discovery` (merges ARP + mDNS +
  vendor + classification), `scheduler` (non-overlapping ~45s sweep), `probes` (OS
  `arp` table parse + `systeminformation` gateway + `bonjour-service` mDNS), and `ipc`.
- Typed IPC: `window.vanta.devices.list()` + a live `vanta:devices` push stream; the
  **Devices** tab now shows real LAN devices (name/type/vendor/IP/MAC/online), keyed by
  MAC, with loading/empty states. Honest substitutions per spec (`signal` = reachability).
- Unprivileged + local-only by design; avoided `local-devices` (its `ip`/`get-ip-range`/
  `ip-address` chain carried high-severity advisories). **0 vulnerabilities.**
- Quality: lint + typecheck clean, 37 tests passing, build + Electron boot verified.

### Added — Phase 1: Electron foundation & UI port (complete)
- Migrated the scaffold to the Electron two-process layout
  (`src/main` / `src/preload` / `src/renderer` / `src/shared`) via `electron-vite`.
- Electron main process with a single sandboxed window
  (`contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`) and a typed
  `contextBridge` preload exposing `window.vanta` (emitted as CommonJS `.cjs`).
- Shared domain + IPC types in `src/shared` (`Device`, `Vuln`, `ThreatEvent`,
  `SystemRow`, `ForecastPoint`, `NetworkNode/Edge`, `TopologyGraph`, `VantaBridge`).
- Ported the VANTA dashboard UI from the prototype at verbatim/99% fidelity: global
  stylesheet, `Icon`, charts (gauge, threat-forecast, sparkline, radar), all six views
  (Dashboard, Network, Vulnerabilities, Devices, Threats, Alerts) + stub, and the app
  shell with working nav.
- Vitest + React Testing Library suite (20 tests) covering types, data, icons, charts,
  views, and app navigation. Build and both TypeScript projects type-check clean.

### Planned (next)
- Build the agent core (`discovery`, `store`, `ipc`, `scheduler`) → live **Devices**.
- Wire **Network topology**, **Vulnerabilities**, then **Threats** (priority).
- Wire the **Dashboard** and produce cross-platform installers.

### Earlier — design & scaffolding
- Project scaffold: Vite + React 19 + TypeScript.
- Approved design specification (now `docs/specs/2026-05-27-vanta-visual-design.md`)
  and phase-by-phase implementation plans (completed; removed in 1.1).
- Project documentation: `README`, agent guide (now `AGENTS.md`), `ARCHITECTURE`, `CONTRIBUTING`,
  `SECURITY`, and this changelog.

---

Maintained by **JD Digital Systems**.
