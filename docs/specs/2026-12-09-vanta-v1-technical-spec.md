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
   non-internal IPv4 interface whose CIDR contains the default gateway. Fall back to
   the first non-internal IPv4. Derive the CIDR, and `targets = enumerate(cidr)`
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
6. **Enrichment.** Vendor via `oui-data` longest prefix (MA-S 9 → MA-M 7 → MA-L 6).
   A private MAC is one with bit `0x02` of the first octet set. Reverse DNS runs only
   when the first resolver is private or inside the CIDR (1.5 s timeout). An SSDP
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
- **Host concurrency 4. Ports per host:** concurrency 48, timeout 700 ms.
- **Per open port:** a `probeService` chosen by port (§4.1), timeout 2.5 s, at most
  16 KB read. TLS ports also run `inspectTls` (§4.2).
- **nmap**, when installed and enabled:
  `nmap -sV -Pn -T4 --version-light -p <open> -oX - <ip>` (90 s timeout per host).
  `parseNmapXml` gives product, version and CPE, and nmap results win over banners.
- **Findings:** `exposureFindings` (port-risk table) + `checkFindings` (probe results)
  + `tlsFindings` + `matchCves` (product, version).
- **Progress** pushes are throttled to ≥ 250 ms. `AbortController` handles cancel.
  `finally` always clears `scanning`.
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
| 11211 | `version` | version | unauthenticated Memcached → High |
| 1883 | MQTT CONNECT (no creds) → CONNACK 0 → DISCONNECT | broker accepts anon | anonymous MQTT → High |
| 2375 | `GET /version` | Docker version | unauthenticated Docker API → Critical |
| 9200 | `GET /` | ES version | unauthenticated Elasticsearch → High |

### 4.2 TLS
`tls.connect({ rejectUnauthorized: false })` reads the peer certificate:
- expired → High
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
| `BASELINE` | `BASELINE` | Low | — |
| `NEW_DEVICE` | `NEW_DEVICE|mac` | Medium | when trusted |
| `DEVICE_OFFLINE` (stationary classes only) | `DEVICE_OFFLINE|mac` | Low | back online |
| `IP_CHANGED` | `IP_CHANGED|mac|ip` | Low | — |
| `GATEWAY_CHANGE` | `GATEWAY_CHANGE|ip` | High | — |
| `GATEWAY_MAC_CHANGE` (ARP-spoof suspicion) | `GATEWAY_MAC_CHANGE|mac` | Critical | — |
| `DNS_CHANGE` | `DNS_CHANGE|servers` | High | — |
| `NEW_OPEN_PORT` (host previously scanned) | `NEW_OPEN_PORT|mac|port` | Low (Medium if risky) | port closes |
| `NEW_FINDING` | `NEW_FINDING|findingKey` | = finding | finding resolved |
| `HOST_FINDINGS` (host's first scan, ≥1 High+) | `HOST_FINDINGS|mac` | worst | — |

**De-dup:** a draft is dropped if an open or acknowledged event with the same
fingerprint exists, or if one was resolved within the 30-minute cooldown.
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
| `kv` | key | Settings, gateway IP/MAC, DNS servers, baseline flag |

On first run, a legacy `vanta-state.json` is imported (hosts and events, with `ts`
synthesized from the file's mtime) and renamed `*.migrated`. Retention pruning runs
daily.

## 7. IPC contract

Every handler is registered through `secureHandle(channel, validator, fn)`. It
verifies `event.senderFrame.url` is the app's own renderer origin and validates the
arguments; anything else rejects.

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
- `setWindowOpenHandler` → deny.
- Permission request/check handlers → deny.
- CSP meta: `connect-src 'none'`.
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
- **Smoke:** Playwright `_electron` under Xvfb boots the packaged-layout build and
  walks every tab with no console errors.

---

Maintained by **JD Digital Systems**.
