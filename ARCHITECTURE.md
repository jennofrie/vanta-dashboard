# Architecture

A map of how VANTA v1.1 fits together.
- Requirements: [`docs/PRD.md`](./docs/PRD.md).
- Algorithms and contracts: [`docs/specs/2026-12-09-vanta-v1-technical-spec.md`](./docs/specs/2026-12-09-vanta-v1-technical-spec.md),
  plus the 1.1 additions in [`docs/specs/2026-12-10-vanta-1.1-edge-and-integrity.md`](./docs/specs/2026-12-10-vanta-1.1-edge-and-integrity.md).
- Locked visual design: [original design spec](./docs/specs/2026-05-27-vanta-visual-design.md).

## Process model

VANTA is a two-process Electron app. The UI is a sandboxed web page that can only *ask*,
and the main process holds the agent that does all the network work.

**Analogy:** a bank. The renderer is the lobby, where customers see their balances
on screens but can't touch the vault. The preload bridge is the teller window: a fixed list of
requests, each checked. The agent is the back office, the only place with keys to the network.

```
┌───────────────────────────────────────────────────────────────────────┐
│ Renderer — React 19 (sandbox, contextIsolation, no Node, CSP)          │
│   VantaProvider (state.tsx): one IPC listener per channel              │
│   views/*  ·  Drawers  ·  ⌘K search  ·  pure helpers (topology,        │
│   health, forecast, format)                                            │
│        │ window.vanta.*  (only functions are exposed)                  │
│ Preload — contextBridge (.cjs; sandboxed preloads must be CommonJS)    │
└────────┬──────────────────────────────────────────────────────────────┘
         │ ipcRenderer.invoke('vanta:<ns>:<method>')  ·  push 'vanta:<channel>'
┌────────▼──────────────────────────────────────────────────────────────┐
│ Main process                                                           │
│   index.ts   window, single-instance lock, navigation/permission lock  │
│   ipc.ts     startRuntime(): wires real OS deps → Agent, registers     │
│              handlers behind isTrustedSender, report export dialog     │
│   Agent      Electron-free orchestrator (dependency-injected):         │
│     sweep loop ─► network/sweep ─► registry ─► threats/rules ─► engine │
│     scan       ─► scan/scanner ─► findings ─► threats/rules ─► engine  │
│     stats loop ─► netstats      maintenance loop ─► store.prune        │
│     store: SqliteStore (node:sqlite, WAL) at {userData}/vanta.db       │
└────────────────────────────────────────────────────────────────────────┘
```

The `Agent` class imports nothing from Electron. All OS access, including sockets, the
neighbour table, `nmap`, notifications and window broadcasts, is injected. As a result
`agent.test.ts` can run the full sweep → threat → scan pipeline against fakes.

## Agent modules (`src/main/agent/`)

| Area | Module | Responsibility |
|---|---|---|
| Orchestration | `agent.ts` | Loops (sweep, stats, auto-scan, maintenance, edge audit), tripwire lifecycle, KEV update, integration delivery, settings, device projection, threat ack/resolve, broadcast |
| | `ipc.ts` | Real dependency wiring, `vanta:*` handlers, report save dialog, `VANTA_OFFLINE` (dev only) |
| | `scheduler.ts` | `Loop`: non-overlapping, dynamic interval, `trigger()` / `reschedule()` |
| | `settings.ts` | `sanitizeSettings` / `mergeSettings`: clamps, enums, drops unknown keys |
| | `projection.ts` | `Host` + scan + findings → UI `Device` |
| | `security.ts` | `isTrustedSender` for IPC frames |
| | `report.ts` | HTML / CSV / JSON export with HTML escaping and CSV formula-injection guard |
| | `netstats.ts` | RX/TX Mb/s accumulator + sparkline series |
| Discovery | `network/iface.ts` | Interface selection, scope lock (/22 cap), gateway (with `/proc/net/route` fallback), DNS, SSID |
| | `network/sweep.ts` | One sweep: prime → listeners → neighbours → liveness → enrich → classify → presence |
| | `network/neighbors.ts` | `/proc/net/arp`, `arp -an`, `arp -a` parsers + validity filter |
| | `network/liveness.ts` | TCP-knock then ICMP fallback; RTT |
| | `network/presence.ts` | Missed-sweep hysteresis, presence sessions |
| | `network/registry.ts` | `ssid\|cidr\|gatewayIp` → stable `networkId`; gateway-MAC, DNS and DHCP-server memory |
| | `network/dhcp.ts` | DHCP server of this computer's lease (macOS `ipconfig`, Linux `nmcli`, Windows CIM) |
| Identity | `identify/netbios.ts` | NBSTAT names + ARP priming |
| | `identify/mdns.ts`, `ssdp.ts`, `rdns.ts` | mDNS (TXT), SSDP + UPnP description, reverse DNS via the LAN resolver only |
| | `identify/vendor.ts` | Offline OUI lookup (`oui-data`), private-MAC detection |
| | `identify/fingerprint.ts`, `labels.ts` | Evidence-scored device classifier, display labels |
| Scanning | `scan/ports.ts` | Profiles, timing, well-known names, port-risk table |
| | `scan/connect.ts` | TCP connect scan, bounded request/response `exchange` |
| | `scan/probes.ts`, `banners.ts` | Read-only service probes and their parsers |
| | `scan/tls.ts` | Certificate + legacy-TLS inspection |
| | `scan/nmap.ts` | Detection, args, XML parsing (`-sV` on open ports only) |
| | `scan/cveRules.ts` | Curated offline CVE rules, version matching, EOL PHP |
| | `scan/findings.ts` | Findings, sorting, host score |
| | `scan/scanner.ts` | Cancellable, host-parallel scan runs; persistence |
| Edge | `edge/igd.ts` | UPnP IGD description / SOAP parsing; only read-only actions can be built |
| | `edge/natpmp.ts` | NAT-PMP public-address query (opcode 0) |
| | `edge/audit.ts` | Audit flow: SSDP → description → external IP → port mappings; NAT class; risk flags |
| | `edge/rules.ts` | `evaluateEdge`: new/removed mappings, WAN IP change, router advisories |
| | `edge/http.ts` | Bounded HTTP(S) requests (size cap, overall deadline) |
| Tripwires | `canary/tripwire.ts`, `listener.ts` | Touch / port-scan rules; inert `node:net` decoy listeners on the LAN address |
| Intelligence | `intel/kev.ts` | CISA KEV parsing, finding enrichment, router-model matching |
| Integrations | `integrations.ts` | Webhook (HMAC-signed) and ntfy payloads |
| Threats | `threats/rules.ts` | Pure `evaluateSweep` (incl. ARP-conflict and DHCP-change) / `evaluateScan` |
| | `threats/engine.ts` | De-dup, cooldown, lifecycle, notification batching |
| Storage | `store/store.ts`, `sqliteStore.ts` | `Store` interface + `node:sqlite` implementation with migrations |
| | `store/legacyImport.ts` | One-time import of the pre-1.0 `vanta-state.json` |
| Utils | `util/ip.ts`, `pool.ts`, `version.ts` | Subnet math, `mapLimit`, version compare |

## Renderer (`src/renderer/src/`)

| Module | Responsibility |
|---|---|
| `state.tsx` / `context.ts` | `VantaProvider` (subscriptions + initial fetch), `useVanta`, `call()` (never an unhandled rejection) |
| `nav.tsx` | View routing, drawer targets, `investigate(event)` |
| `topology.ts` | Rings around the gateway, WAN node, paths, risk states (pure) |
| `health.ts` | Composite 0–100 security health score (pure) |
| `forecast.ts` | 15-day actual series + trailing 7-day mean "predicted" line with confidence (pure) |
| `format.ts` | Relative times, durations, axis maxima (pure) |
| `views/*` | Dashboard, Threats, Alerts, Devices, Network, Exposure, Vulnerabilities, Settings, Help, Drawers |

## Data flow

1. **Sweep** (default every 60 s, never overlapping) produces hosts and a network context.
2. The **registry** resolves the network identity. A changed gateway MAC on a known network is
   flagged, not silently re-baselined.
3. **`evaluateSweep`** produces event candidates. The **engine** de-duplicates them by fingerprint,
   persists them, and batches a notification.
4. New devices can trigger a quick **scan**. Scans produce findings, and **`evaluateScan`** turns new
   ports and findings into events.
5. The **edge audit** runs after the first sweep of a network and every `edge.intervalMin`.
   **`evaluateEdge`** compares it with the previous audit of that network.
6. **Tripwire** hits arrive asynchronously from the listeners. **`evaluateCanaryHit`** turns
   them into events.
7. New open events at or above the integration threshold go to the configured webhook / ntfy
   endpoints, fire-and-forget.
8. Every change is **pushed** to the renderer (`vanta:devices`, `:network`, `:status`, `:scan`,
   `:threats`, `:stats`, `:settings`, `:edge`, `:canary`, `:intel`). Each push has exactly one
   listener, in `VantaProvider`.

## IPC surface

| Bridge | Invoke channels | Push channel |
|---|---|---|
| `ping` | `vanta:ping` | — |
| `app` | `vanta:app:info`, `vanta:app:quit` | — |
| `network` | `vanta:network:current` | `vanta:network` |
| `status` | `vanta:status:current` | `vanta:status` |
| `devices` | `vanta:devices:list` / `:rescan` / `:update` / `:forget` / `:history` | `vanta:devices` |
| `stats` | `vanta:stats:current` | `vanta:stats` |
| `scan` | `vanta:scan:run` / `:cancel` / `:current` | `vanta:scan` |
| `threats` | `vanta:threats:current` / `:acknowledge` / `:resolve` / `:acknowledgeAll` | `vanta:threats` |
| `settings` | `vanta:settings:get` / `:update` | `vanta:settings` |
| `report` | `vanta:report:export` | — |
| `data` | `vanta:data:clear` | — |
| `edge` | `vanta:edge:current` / `:audit` | `vanta:edge` |
| `canary` | `vanta:canary:current` | `vanta:canary` |
| `intel` | `vanta:intel:current` / `:updateKev` | `vanta:intel` |
| `integrations` | `vanta:integrations:test` | — |
| `onNavigate` | — | `vanta:navigate` (notification click) |

## Security boundaries

- **Scope lock:** targets come only from the active *physical* interface's own subnet, capped at
  the /22 around our address. VPN, tunnel and VM interfaces are never eligible. At scan time the
  interface, IP and gateway MAC are re-verified, and every host is re-checked before it is touched.
  A network change cancels a running scan.
- **Unprivileged:** connect scans, UDP queries and the system `ping`. No raw sockets and no elevation.
- **Local by default:** no telemetry. Reverse DNS goes only to a LAN resolver. SSDP descriptions are
  fetched only from the responding in-scope IP, and the router audit's SOAP control URLs must be on
  the gateway's own address. The only internet traffic is user-initiated (KEV download, one fixed
  URL) or user-configured (webhook / ntfy URLs; http(s) only, no embedded credentials).
- **Read-only edge:** `AddPortMapping` / `DeletePortMapping` are never constructed. Tripwires bind
  to the LAN address only and send nothing.
- **Renderer:** `sandbox`, `contextIsolation`, no `nodeIntegration`, CSP `connect-src 'none'`,
  and no inlined assets. Navigation, redirects, webviews and permission requests are all denied.
  Only allowlisted documentation links open, and they open in the system browser.
- **IPC:** a sender-origin check on every handler, and argument validation in the agent.

---

Created and maintained by **JD Digital Systems**.
