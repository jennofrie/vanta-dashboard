# VANTA v1.0 — Technical Specification

**Date:** 2026-12-09 · **Status:** Implemented · **Requirements:** [PRD](../PRD.md)

This spec defines the v1.0 architecture, data model, algorithms and contracts. It
supersedes the agent sections of the original
[design spec](../superpowers/specs/2026-05-27-vanta-network-monitor-design.md). That
document remains the reference for the locked visual design and per-tab intent.

---

## 1. Process model

```
Renderer (React 19, sandboxed) ── window.vanta.* ── Preload (contextBridge, .cjs)
                                                         │ typed IPC (validated)
Main process ─ Agent ───────────────────────────────────┘
  ├─ network/      interface + scope lock, neighbor tables, sweep, probes
  ├─ identify/     mDNS, SSDP/UPnP, NetBIOS, rDNS, vendor, fingerprint classifier
  ├─ scan/         port profiles, connect scan, service probes, TLS, nmap, CVE rules
  ├─ threats/      rule engine, de-dup, lifecycle, notifications
  ├─ store/        SqliteStore (node:sqlite) + migrations + legacy JSON import
  ├─ report/       HTML / CSV / JSON export
  └─ runtime       schedulers, settings, logger, IPC registration
```

The renderer stays pure presentation. One `VantaProvider` owns all subscriptions, and
hooks read from that context, so each IPC channel has exactly one listener.

## 2. Shared data model (`src/shared/types.ts`)

Key types (abridged; the source is authoritative):

```ts
type Severity = 'Critical' | 'High' | 'Medium' | 'Low'
type DeviceClass = 'router'|'server'|'computer'|'phone'|'tablet'|'tv'|'camera'
                 |'speaker'|'watch'|'printer'|'nas'|'console'|'iot'|'unknown'

interface Host {                       // agent-side, persisted
  mac: string; ip: string
  hostname: string | null; hostnameSource: NameSource | null
  customName: string | null; vendor: string | null; privateMac: boolean
  deviceClass: DeviceClass; classConfidence: number; classEvidence: string[]
  model: string | null; os: string | null; services: string[]
  online: boolean; latencyMs: number | null; missedSweeps: number
  firstSeen: number; lastSeen: number
  trusted: boolean; notes: string; isGateway: boolean; isSelf: boolean
}

interface Device { /* UI projection: name,type,ico,mac,ip,online,signal,role,vendor
                      + identity, presence, trust, risk fields */ }

interface Finding {
  key: string            // `${mac}|${id}|${port ?? '-'}`, unique
  id: string             // CVE-2024-6387 | EXPOSURE-23 | VANTA-REDIS-NOAUTH | VANTA-TLS-EXPIRED
  category: 'cve' | 'exposure' | 'misconfig' | 'tls'
  title; severity; score; system; patch
  mac; ip; port: number | null
  description; remediation; evidence; references: string[]
  firstSeen: number; lastSeen: number
}

interface ThreatEvent {
  id: string; ts: number; rule: ThreatRule; fingerprint: string
  sev; source; title; desc; region          // region = zone (LAN / Gateway / DNS / host class)
  hostMac: string | null
  status: 'open' | 'acknowledged' | 'resolved'; resolvedAt: number | null
}
```

`time` / `age` strings are **never stored**. The renderer formats them from timestamps.

## 3. Discovery pipeline

Every sweep (default 60 s, configurable 20–3,600 s, never overlapping):

1. **Interface & scope** (`network/iface.ts`, pure `selectInterface`). Pick the
   physical, non-internal IPv4 interface whose CIDR contains the default gateway. Fall
   back to the first physical one. Tunnels, VPNs, container bridges and VM adapters are
   never eligible (`isVirtualInterface`, which also matches Windows adapter names). With
   a full-tunnel VPN the gateway sits inside the tunnel, and sweeping it would reach a
   remote network. If only virtual interfaces exist, nothing is monitored. Derive the CIDR, and `targets = enumerate(cidr)`
   capped at 1,024. A larger subnet sweeps the /22 containing our own IP. Network,
   broadcast and our own address are excluded.
2. **Prime + NetBIOS** (`identify/netbios.ts`). One UDP socket sends an NBSTAT
   query (`*` wildcard, type 0x21) to each target on port 137, paced in batches of
   64 every 15 ms. Replies arrive over ~1.5 s. The queries make the kernel ARP every
   target, and the replies give Windows/Samba names.
3. **Parallel listeners.** mDNS browse over ~30 service types, keeping TXT records
   (2.5 s), and SSDP `M-SEARCH ssdp:all` (2.5 s).
4. **Neighbor table** (`network/neighbors.ts`). Linux reads `/proc/net/arp` directly
   (flags `0x2` = complete), macOS runs `arp -an`, Windows runs `arp -a`. Every row
   passes `isValidNeighbor`: unicast MAC (multicast bit clear), not
   `00:00:00:00:00:00` / `ff:…`, IP inside the CIDR.
5. **Liveness** (`network/liveness.ts`). For each neighbor without a response signal
   this sweep, a TCP connect probe over `[80, 443, 22, 445, 139, 62078, 8080, 554,
   9100, 7000]` stops at the first answer. `ECONNREFUSED` counts as alive, and the
   RTT becomes the latency. Otherwise the system `ping` runs once (platform flags;
   RTT parsed). Concurrency is 24.
6. **Enrichment.** UPnP description fetches have an overall 4 s deadline as well as the
   idle timeout, because a device trickling bytes must not stall the sweep. Vendor via `oui-data` longest prefix (MA-S 9 → MA-M 7 → MA-L 6).
   A private MAC is one with bit `0x02` of the first octet set. Reverse DNS runs only
   through a resolver inside the LAN CIDR (1.5 s timeout). A private resolver elsewhere,
   such as a VPN's DNS, is a third party and is never used. An SSDP
   description is fetched only from `LOCATION` URLs whose host equals the responding
   in-scope IP, over plain HTTP, ≤ 64 KB, at most every 6 h per device.
7. **Merge & classify** (`identify/fingerprint.ts`). Evidence-scored (§3.1).
8. **Presence** (`network/presence.ts`, pure). A host that responded to any probe,
   or whose Linux neighbor state is complete and new this sweep, is online and has
   `missedSweeps = 0`. Otherwise `missedSweeps++`, and it is offline once
   `missedSweeps ≥ offlineAfterMissedSweeps` (default 2). Online/offline transitions
   open and close `presence` sessions.
9. **Persist → threats → push** `vanta:devices`, `vanta:network`, `vanta:status`.

### 3.1 Fingerprint scoring
Each signal adds weighted votes `{class, weight, evidence}`:

| Signal | Example | Weight |
|---|---|---|
| Is default gateway | — | router 10 |
| mDNS TXT model | `model=MacBookPro18,3` → computer; `iPhone` → phone; `AppleTV` → tv | 6 |
| mDNS service type | `_ipp._tcp` → printer; `_googlecast._tcp` → tv; `_hap._tcp` → iot | 4 |
| SSDP deviceType / SERVER | `MediaRenderer` → tv; `InternetGatewayDevice` → router | 4 |
| Open ports (last scan) | 9100/631 → printer; 554 → camera; 62078 → phone; 5000+5001 → nas | 3 |
| Hostname pattern | `iphone`, `desktop-`, `diskstation`, `ps5` | 3 |
| Vendor OUI pattern | Hikvision → camera; Synology → nas; Espressif → iot | 2 |
| NetBIOS name present | → computer | 1 |

`class = argmax(sum)`; `confidence = top / (top + second + 2)`, clamped to 0–1. With
no votes the class is `unknown` and the confidence is 0. The evidence strings are
shown in the device drawer.

## 4. Scan pipeline (`scan/`)

`runScan({ macs?, profile, signal })`:

- **Targets:** online, in-scope hosts (optionally a MAC subset), excluding none. Our
  own host is included: self-exposure matters.
- **Scope re-validation:** the sweep context can be stale, because the machine may change
  networks between sweeps. A scan therefore starts only if:
  - the interface still holds our IP and netmask (`interfaceStillActive`),
  - the default gateway IP is unchanged,
  - the gateway still answers with the recorded MAC (one TCP knock refreshes a stale
    ARP entry).

  Otherwise it refuses, and the agent re-sweeps instead. Each host is re-checked just
  before it is touched, and a scope loss stops the scan ("Network changed — scan
  stopped"). A sweep that sees a different network or interface cancels any running scan.
- **Data races:** `clearData()` and `forgetDevice()` bump generation counters. A sweep
  that started earlier discards its results. A scan persists only hosts that still exist,
  and persists nothing if data was cleared while it ran.
- **Host concurrency 4. Ports per host:** concurrency 48 (64 for Extended); connect
  timeout 600 / 700 / 800 ms for Quick / Standard / Extended.
- **Per open port:** a `probeService` chosen by port (§4.1), 6 probes in parallel per
  host, timeout 2.5 s, at most 16 KB read. TLS ports also run `inspectTls` (§4.2),
  3 in parallel.
- **nmap**, when installed and enabled:
  `nmap -sV -Pn -n -T4 --version-light --host-timeout 90s -p <open> -oX - <ip>`
  (only already-open ports; `-n` so nmap never does its own DNS). `parseNmapXml`
  gives product, version and CPE, and nmap results win over banners. Availability is
  cached for 10 minutes.
- **Findings:** `exposureFindings` (port-risk table) + `checkFindings` (probe results)
  + `tlsFindings` + `matchCves` (product, version).
- **Progress** is pushed when each host starts and finishes (≤ 2 pushes per host).
  `AbortController` handles cancel. A host interrupted by a cancel is **not**
  persisted, so a partial result never resolves findings. `finally` always clears
  `scanning`.
- **Persist:** findings get `firstSeen` from the store. For each scanned host, any
  previous finding that is absent now is marked resolved. A scan-history row stores
  the counts by severity.

### 4.1 Service probes (read-only)
| Port(s) | Probe | Yields | Check |
|---|---|---|---|
| 22 | read greeting | `SSH-2.0-OpenSSH_9.6p1` | — |
| 21 | read 220; `USER anonymous` / `PASS` | product, version | anonymous FTP → Medium |
| 23 | read banner | — | (exposure High) |
| 25/587, 110, 143 | read greeting | product, version | — |
| 80/8080/8000/8008/8888/5000/9000 … | `HEAD /` then `GET /` (≤16 KB) | Server, X-Powered-By, title | EOL PHP → Medium |
| 443/8443/… | TLS + HTTP over TLS | as above + cert | §4.2 |
| 554 | RTSP `OPTIONS` | Server | — |
| 3306 | read handshake | MySQL/MariaDB version | — |
| 6379 | `PING` | `+PONG` | unauthenticated Redis → Critical |
| 11211 | `version` | version | Memcached exposed (no auth by default) → Medium |
| 1883 | MQTT CONNECT (no creds) → CONNACK 0 → DISCONNECT | broker accepts anon | anonymous MQTT → High |
| 2375 | `GET /version` | Docker version | unauthenticated Docker API → Critical |
| 9200 | `GET /` | ES version | unauthenticated Elasticsearch → High |

### 4.2 TLS
`tls.connect({ rejectUnauthorized: false })` reads the peer certificate:
- expired → Medium. On a LAN this is a hygiene finding, not a direct exploit. The
  real risk is that it trains people to click through browser warnings. (The PRD
  draft said High; Medium was chosen during implementation.)
- expires in < 14 days → Low
- self-signed (issuer equals subject) → Low

A second handshake with `maxVersion: 'TLSv1.1'` and `ciphers: 'DEFAULT@SECLEVEL=0'`
reports legacy TLS as Medium when it succeeds.

### 4.3 CVE rules (`scan/cveRules.ts`)
Each rule has `{ id, product, affected: VersionRange[], cvss, severity, title,
fixed, references }`. Matching uses `compareVersions`, which tokenizes into
numeric/alpha segments (`9.6p1` → `[9, 6, 'p', 1]`). The shipped rules are real CVEs:
OpenSSH CVE-2024-6387 / CVE-2023-48795 / CVE-2018-15473, Dropbear CVE-2016-7406,
vsftpd CVE-2011-2523, ProFTPD CVE-2015-3306, Apache httpd CVE-2021-41773 /
CVE-2021-42013, nginx CVE-2021-23017, Exim CVE-2019-10149, Samba CVE-2017-7494,
IIS 6.0 CVE-2017-7269, and OpenSSL (Heartbleed) CVE-2014-0160.

Every CVE finding carries the caveat *"Version-based match. Distributions may
back-port fixes without changing the banner version."*

## 5. Threat engine (`threats/`)

Two pure evaluators. `evaluateSweep(ctx)` uses the previous and current hosts,
gateway IP/MAC and DNS servers, and whether this is the first sweep.
`evaluateScan(ctx)` uses the previous and current host scans and findings. Both
produce `EventDraft[]`, each with a **fingerprint**.

| Rule | Fingerprint | Severity | Auto-resolve |
|---|---|---|---|
| `BASELINE` *(informational)* | `BASELINE|networkId` | Low | stored resolved |
| `NETWORK_CHANGE` *(informational)* | `NETWORK_CHANGE|networkId` | Low | stored resolved |
| `NEW_DEVICE` | `NEW_DEVICE|mac` | Medium (High if gateway) | when trusted |
| `DEVICE_OFFLINE` (stationary classes only) | `DEVICE_OFFLINE|mac` | Low (Medium for cameras) | back online |
| `IP_CHANGED` *(informational)* | `IP_CHANGED|mac|ip` | Low | stored resolved |
| `GATEWAY_CHANGE` | `GATEWAY_CHANGE|networkId|ip` | High | — |
| `GATEWAY_MAC_CHANGE` (ARP-spoof suspicion) | `GATEWAY_MAC_CHANGE|networkId|mac` | Critical | — |
| `GATEWAY_MAC_CHANGE` (several MACs claim the gateway IP) | `GATEWAY_MAC_CHANGE|multi|mac` | High | — |
| `DNS_CHANGE` | `DNS_CHANGE|networkId|servers` | High if a public resolver was added, else Medium | — |
| `NEW_OPEN_PORT` (host previously scanned) | `NEW_OPEN_PORT|mac|port` | Low (Medium if risky) | port closes |
| `NEW_FINDING` | `NEW_FINDING|findingKey` | = finding | finding resolved |
| `HOST_FINDINGS` (host's first scan, ≥1 High+) | `HOST_FINDINGS|mac` | worst | — |

**Network identity:** `network/registry.ts` maps a signature `ssid|cidr|gatewayIp` to a
stable `networkId` (the gateway MAC first seen there). Joining a *different* network
yields `NETWORK_CHANGE` and a fresh baseline. The *same* signature with a new gateway
MAC yields `GATEWAY_MAC_CHANGE`, never a silent re-baseline. Devices from other
networks stay in the store but are hidden from the current view.

**De-dup:** a draft is dropped if an open or acknowledged event with the same
fingerprint exists, or if one was resolved within the 30-minute cooldown.
Informational events are inserted already resolved, so they never inflate counts.

**Acknowledging with intent:** acknowledging `NEW_DEVICE` marks the device trusted;
acknowledging a single-MAC `GATEWAY_MAC_CHANGE` accepts the new MAC as the baseline.
**Lifecycle:** open → acknowledged → resolved. `activeCount` = open Critical + High.

**Notifications:** new events ≥ `minSeverity` produce at most one OS notification
per batch (a summary when there are more than 2).

## 6. Store (`store/sqliteStore.ts`, `node:sqlite`)

The database is WAL-mode `{userData}/vanta.db`, with `PRAGMA user_version`
migrations.

| Table | Key | Purpose |
|---|---|---|
| `hosts` | mac | Host JSON + indexed ip / online / last_seen |
| `presence` | id | (mac, start, end) sessions |
| `events` | id | Event JSON + ts / status / fingerprint indices |
| `findings` | key | Finding JSON + mac / first_seen / resolved_at |
| `host_scans` | mac | Latest `HostScan` JSON |
| `scans` | id | Scan history (ts, duration, counts) |
| `samples` | ts | Per-sweep device counts (sparklines) |
| `kv` | key | `settings`, `network.registry` (per-network gateway MAC, DNS), `sweep.lastAt` |

On first run, a legacy `vanta-state.json` is imported (hosts and events, with `ts`
synthesized from the file's mtime) and renamed `*.migrated`. Retention pruning runs
every 6 h and whenever `retentionDays` changes. Only *resolved* events are pruned;
open and acknowledged events are still live (they de-duplicate repeats).
Presence sessions left open by a crash are closed at the last recorded sweep on
start.

## 7. IPC contract

Every handler is registered through one `handle(channel, fn)` wrapper in
`agent/ipc.ts`. It checks `isTrustedSender(event.senderFrame.url)` (the bundled
`file://` renderer, or the dev-server origin in development) and rejects anything
else. Arguments are validated inside the Agent methods: MAC/ID shape checks, enum
checks, and `sanitizeSettings` (clamps numbers, drops unknown keys). Errors are
logged in full and re-thrown to the renderer with the message only.

| Bridge method | Channel | Notes |
|---|---|---|
| `app.info()` / `app.quit()` | `vanta:app:info` / `:quit` | version, platform, user, host |
| `network.current()` / `subscribe` | `vanta:network(:current)` | interface, CIDR, gateway, DNS, SSID |
| `status.current()` / `subscribe` | `vanta:status(:current)` | monitoring, sweep times, nmap |
| `devices.list/subscribe/rescan/update/forget/history` | `vanta:devices*` | update = {customName, trusted, notes} |
| `stats.current/subscribe` | `vanta:stats*` | RX/TX + device-count & event sparkline series |
| `scan.run(opts)/cancel/current/subscribe` | `vanta:scan*` | opts = {profile?, macs?} |
| `threats.current/subscribe/acknowledge/resolve/acknowledgeAll` | `vanta:threats*` | ids validated |
| `settings.get/update/subscribe` | `vanta:settings*` | `sanitizeSettings` clamps & enums |
| `report.export(format)` | `vanta:report:export` | json / csv / html via save dialog |
| `data.clear()` | `vanta:data:clear` | wipes store, keeps settings |

## 8. Settings (defaults)
`sweepIntervalSec 60` · `offlineAfterMissedSweeps 2` · `autoScanIntervalMin 0`
(off) · `scanNewDevices true` · `scanProfile 'standard'` · `useNmap true` ·
`serviceProbes true` · `tlsChecks true` · `discovery { netbios, mdns, ssdp,
reverseDns: true }` · `notifications { enabled true, minSeverity 'High' }` ·
`retentionDays 90`.

## 9. Hardening
- Single-instance lock.
- `will-navigate` / `will-redirect` deny outside the app origin.
- `setWindowOpenHandler` → deny in-app windows. Only `https:` links to an allowlisted
  documentation host (`EXTERNAL_LINK_HOSTS`: NVD, Docker, Redis, PHP) open in the system
  browser. A unit test extracts every reference URL from the scan engine and asserts it
  is on the allowlist.
- Dev only: in-app navigation is allowed solely within the dev server's exact origin.
- Permission request/check handlers → deny.
- CSP meta: `connect-src 'none'`, `font-src 'self'`. Vite never inlines assets as
  `data:` URIs (`assetsInlineLimit: 0`), so the policy holds without exceptions.
- `will-attach-webview` → deny.
- The sandboxed preload exposes only functions.
- `before-quit` → `agent.stop()`: abort scan, stop schedulers, destroy sockets,
  close the DB.
- Rotating log at `{userData}/logs/vanta.log` (1 MB × 3). Scheduler failures are
  logged, never swallowed.

## 10. Testing
- **Unit:** pure, fixture-driven. Neighbor parsers (Linux, macOS, Windows fixtures);
  NetBIOS encode/decode; SSDP header and XML parsers; fingerprint; presence;
  version compare and CVE matching; nmap XML; banner parsers; TLS evaluation;
  threat rules and de-dup; settings sanitizer; topology; health; forecast.
- **Integration:** SqliteStore on `:memory:`; the agent pipeline against fake probes.
- **Renderer:** views rendered against a fake bridge carrying realistic payloads.
- **E2E** (`npm run e2e`, `e2e/app.e2e.ts`): Playwright `_electron` under Xvfb boots
  the built app with an isolated data dir (`VANTA_USER_DATA`) and the agent offline
  (`VANTA_OFFLINE=1`, so no interface and no packets: CI runners are not anyone's
  LAN). It checks:
  - renderer isolation (no `require` / `process`; the bridge can't be modified),
  - the bridge and agent status,
  - the honest no-network state,
  - every view,
  - settings persistence,
  - sanitising of hostile IPC input,
  - zero console errors.

  Both environment variables are ignored in packaged builds.
- **CI** (`.github/workflows/ci.yml`): typecheck, lint, unit and E2E on every push
  and PR. Version tags also build unsigned installers for macOS, Windows and Linux.

---

Maintained by **JD Digital Systems**.
