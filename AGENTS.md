# Project Guide — VANTA

Instructions for any AI coding agent working in this repository. Keep this file
concise; it is loaded into context on every session.

## What this is

VANTA is a cross-platform **Electron** desktop app that monitors the user's **own**
local network: device discovery, vulnerability scanning, live topology, and a
classified threat feed. The UI is a fixed design that must be reproduced at **99%
visual fidelity** — do not redesign it.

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

Two-process Electron app. Full detail in [ARCHITECTURE.md](./ARCHITECTURE.md), the v1.0
technical spec in `docs/specs/`, requirements in `docs/PRD.md`, and the locked visual
design spec under `docs/superpowers/specs/`.

- `src/renderer/` — React UI. **Pure presentation. Never access the network here.**
  It talks to the agent only through `window.vanta.*`.
- `src/preload/` — the typed `contextBridge` API surface. The only bridge between
  renderer and main.
- `src/main/agent/` — the **Agent**. `agent.ts` is an Electron-free orchestrator with all
  OS access injected; `ipc.ts` wires the real dependencies. Folders:
  - `network/`: interface + scope, sweep, neighbours, liveness, presence, network registry
  - `identify/`: NetBIOS, mDNS, SSDP, rDNS, vendor, fingerprint
  - `scan/`: ports, connect, probes/banners, TLS, nmap, CVE rules, findings, scanner
  - `threats/`: rules + engine
  - `store/`: `SqliteStore` on `node:sqlite`, legacy JSON import
  - `util/`

  Pure logic lives in pure functions with fixture tests.
- `src/shared/types.ts` — every cross-process type (`Host`, `Device`, `Finding`, `HostScan`,
  `ScanResult`, `ThreatEvent`, `ThreatsState`, `NetworkInfo`, `AgentStatus`, `Settings`,
  `NetStats`, `VantaBridge`, …).
- Renderer state: one `VantaProvider` (`state.tsx`) holds every subscription; views read it
  via `useVanta()` (`context.ts`) and fire actions with `call()`.

## Conventions

- **TypeScript** throughout. Prefer real types; avoid `any` unless truly necessary.
- **React:** functional components + hooks, ES modules.
- **Module boundaries:** agent logic stays in `src/main`; never import Node/network
  APIs into the renderer. Cross-process data must use a `src/shared` type.
- **Visual fidelity:** preserve the original CSS (including `oklch` values) verbatim.
  When a UI value can't be obtained for real, substitute an honest real value behind
  the same visual element — never fake data. See the spec's "honest substitutions".
- **Commits:** Conventional Commits (`feat:`, `fix:`, `chore:`, `docs:`, `refactor:`).
- **Tests:** the parsers, classifiers, topology layout, threat rules, and scoring are
  pure functions — cover them with fixture-driven unit tests. Renderer tests render
  inside `VantaProvider` with `installMockBridge()` (`src/renderer/src/testing/`).
- **Dev-only env vars** (ignored when packaged): `VANTA_USER_DATA` (isolated data dir),
  `VANTA_OFFLINE=1` (agent sees no interface → sends no packets; required for CI).

## Security rules (non-negotiable)

- Scan **only** the local subnet of the active interface. Never scan internet hosts or
  anything beyond the LAN.
- Run unprivileged by default; request elevation only for opt-in deep nmap scans.
- No telemetry, no cloud calls, no data exfiltration. Everything stays local.
- Keep the renderer sandboxed: `contextIsolation: true`, `nodeIntegration: false`.

## Current state — v1.0.0

All views are live with real LAN data and contain no mock data. Installers come from
`npm run package`:
- macOS: dmg/zip
- Windows: NSIS
- Linux: AppImage/deb

CI (`.github/workflows/ci.yml`) runs typecheck, lint, unit and E2E tests. See
[CHANGELOG.md](./CHANGELOG.md) and [docs/ROADMAP.md](./docs/ROADMAP.md).

**Known pending items:**
- Code signing and notarization are not configured; tagged CI builds are unsigned (roadmap R7).
- Devices that ignore every unicast probe and never appear in the neighbour table can be
  missed. A raw-ARP Rust sidecar is roadmap R1.

---

Created and maintained by **JD Digital Systems**.
