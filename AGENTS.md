# Project Guide — VANTA

Instructions for coding agents and contributors working in this repository. Keep this
file concise; tools load it into context on every session.

## What this is

VANTA is a cross-platform **Electron** desktop app that monitors the user's **own**
local network:
- device discovery and identity;
- vulnerability scanning;
- live topology;
- router edge exposure;
- LAN tripwires;
- a classified threat feed.

The UI reproduces a fixed design at **99% visual fidelity**. Do not redesign it; new
screens reuse its existing classes and tokens.

## Commands

```bash
npm install      # dependencies
npm run dev      # run app with HMR
npm run build    # type-check + build
npm run lint     # eslint
npm test         # unit/integration tests (vitest projects: agent, renderer)
npm run e2e      # build + Electron E2E (needs a display; CI uses xvfb-run)
npm run package  # build distributable (electron-builder)
```

## Architecture (read before editing)

Two-process Electron app. Detailed references:
- [ARCHITECTURE.md](./ARCHITECTURE.md): how it fits together;
- `docs/specs/`: the v1.0 technical spec, the 1.1 edge-and-integrity spec, and the locked visual design spec;
- `docs/PRD.md`: requirements.

- `src/renderer/` — React UI. **Pure presentation. Never access the network here.**
  It talks to the agent only through `window.vanta.*`.
- `src/preload/` — the typed `contextBridge` API surface. The only bridge between
  renderer and main.
- `src/main/agent/` — the **Agent**. `agent.ts` is an Electron-free orchestrator with all
  OS access injected; `ipc.ts` wires the real dependencies. Folders:

  | Folder | Contents |
  |---|---|
  | `network/` | interface and scope, sweep, neighbours, liveness, presence, network registry, DHCP server |
  | `identify/` | NetBIOS, mDNS, SSDP, rDNS, vendor, fingerprint |
  | `scan/` | ports, connect, probes/banners, TLS, nmap, CVE rules, findings, scanner |
  | `edge/` | router audit: IGD/SOAP parsing (read-only actions only), NAT-PMP, audit flow, rules |
  | `canary/` | tripwire rules and decoy listeners |
  | `intel/` | CISA KEV parsing, finding enrichment, router-model matching |
  | `integrations.ts` | webhook / ntfy payloads |
  | `threats/` | rules and engine |
  | `store/` | `SqliteStore` on `node:sqlite`, legacy JSON import |
  | `util/` | shared helpers |

  Pure logic lives in pure functions with fixture tests.
- `src/shared/types.ts` — every cross-process type (`Host`, `Device`, `Finding`, `ScanResult`,
  `ThreatEvent`, `EdgeState`, `CanaryState`, `IntelState`, `Settings`, `VantaBridge`, …).
- Renderer state: one `VantaProvider` (`state.tsx`) holds every subscription; views read it
  via `useVanta()` (`context.ts`) and fire actions with `call()`.

## Conventions

- **TypeScript** throughout. Prefer real types; avoid `any`.
- **React:** functional components + hooks, ES modules. No `setState` inside effects.
- **Module boundaries:** agent logic stays in `src/main`; never import Node/network
  APIs into the renderer. Cross-process data must use a `src/shared` type.
- **Settings arrive over IPC**: every field is clamped or validated in `settings.ts`.
- **Visual fidelity:** preserve the original CSS (including `oklch` values) verbatim.
  When a value can't be obtained for real, show an honest substitute — never fake data.
- **Commits:** Conventional Commits (`feat:`, `fix:`, `chore:`, `docs:`, `refactor:`).
- **Tests:** parsers, classifiers, rules and scoring are pure functions covered by
  fixture tests. Agent features have an end-to-end test with injected fakes
  (`agent.test.ts`, `agent.features.test.ts`). Renderer tests render inside
  `VantaProvider` with `installMockBridge()` (`src/renderer/src/testing/`).
- **Dev-only env vars** (ignored when packaged): `VANTA_USER_DATA` (isolated data dir),
  `VANTA_OFFLINE=1` (agent sees no interface → sends no packets; required for CI).

## Security rules (non-negotiable)

- Scan **only** the local subnet of the active interface. Never scan internet hosts.
- The router audit sends only `GetExternalIPAddress` and `GetGenericPortMappingEntry` (plus
  the NAT-PMP address query), to the gateway only. Never construct `AddPortMapping` or
  `DeletePortMapping`.
- Tripwires bind only to the LAN interface address, close each connection immediately, and
  send nothing.
- Run unprivileged by default; request elevation only for opt-in deep nmap scans.
- No telemetry. The only internet traffic is user-initiated or user-configured: the CISA
  KEV download (one fixed URL) and webhook/ntfy delivery to endpoints the user enters.
- Keep the renderer sandboxed: `contextIsolation: true`, `nodeIntegration: false`.

## Current state — v1.1.0

Version 1.1.0 is a full LAN monitor with five additions:
- router edge audit;
- LAN tripwires;
- ARP and DHCP integrity rules;
- KEV intelligence;
- webhook/ntfy integrations and a background tray mode.

Installers come from `npm run package`:
- macOS: dmg/zip
- Windows: NSIS
- Linux: AppImage/deb

CI (`.github/workflows/ci.yml`) runs typecheck, lint, unit and E2E tests. See
[CHANGELOG.md](./CHANGELOG.md) and [docs/ROADMAP.md](./docs/ROADMAP.md).

**Known pending items:**
- Code signing and notarization are not configured; tagged CI builds are unsigned (R7).
- Devices that ignore every unicast probe can be missed. A raw-ARP sidecar is R1.
- Launch at login is not implemented on Linux.

---

Created and maintained by **JD Digital Systems**.
