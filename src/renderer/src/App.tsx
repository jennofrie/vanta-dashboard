import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Icon } from './components/Icon'
import { ErrorBoundary } from './components/ErrorBoundary'
import { DashboardView } from './views/DashboardView'
import { NetworkView } from './views/NetworkView'
import { ExposureView } from './views/ExposureView'
import { VulnerabilitiesView } from './views/VulnerabilitiesView'
import { DevicesView } from './views/DevicesView'
import { ThreatsView } from './views/ThreatsView'
import { AlertsView } from './views/AlertsView'
import { SettingsView } from './views/SettingsView'
import { HelpView } from './views/HelpView'
import { DeviceDrawer, FindingDrawer } from './views/Drawers'
import { VantaProvider } from './state'
import { useVanta, call } from './context'
import { NavContext, VIEW_IDS, type DrawerTarget, type Nav, type ViewId } from './nav'
import { relTime } from './format'

type NavItem = { id: ViewId; label: string; icon: string }
const NAV: NavItem[] = [
  { id: "dashboard",       label: "Dashboard",         icon: "grid" },
  { id: "threats",         label: "Threats",           icon: "threat" },
  { id: "alerts",          label: "Alerts & Incidents",icon: "bell" },
  { id: "devices",         label: "Devices",           icon: "device" },
  { id: "network",         label: "Network",           icon: "network" },
  { id: "exposure",        label: "Exposure",          icon: "globe" },
  { id: "vulnerabilities", label: "Vulnerabilities",   icon: "bug" },
]
const LABELS: Record<ViewId, string> = {
  dashboard: 'Dashboard', threats: 'Threats', alerts: 'Alerts & Incidents', devices: 'Devices', network: 'Network', exposure: 'Exposure',
  vulnerabilities: 'Vulnerabilities', help: 'Help & Support', settings: 'Settings'
}

interface Hit { kind: 'device' | 'finding' | 'event'; id: string; title: string; meta: string; ico: string; run: () => void }

function initials(name: string): string {
  const parts = name.replace(/[^\p{L}\p{N}\s._-]/gu, '').split(/[\s._-]+/).filter(Boolean)
  return ((parts[0]?.[0] ?? 'V') + (parts[1]?.[0] ?? parts[0]?.[1] ?? '')).toUpperCase()
}

function Shell() {
  const { devices, scan, threats, network, status, app, now, api } = useVanta()
  const [view, setView] = useState<ViewId>("dashboard")
  const [drawer, setDrawer] = useState<DrawerTarget>(null)
  const [q, setQ] = useState('')
  const [searchOpen, setSearchOpen] = useState(false)
  const [cursorState, setCursorState] = useState({ q: '', i: 0 })
  const cursor = cursorState.q === q ? cursorState.i : 0
  const setCursor = (f: number | ((c: number) => number)) =>
    setCursorState((s) => ({ q, i: typeof f === 'function' ? f(s.q === q ? s.i : 0) : f }))
  const searchRef = useRef<HTMLInputElement>(null)

  const nav: Nav = useMemo(() => ({
    view,
    go: (v) => { setView(v); setDrawer(null) },
    openDevice: (mac) => setDrawer({ kind: 'device', mac }),
    openFinding: (key) => setDrawer({ kind: 'finding', key }),
    closeDrawer: () => setDrawer(null)
  }), [view])

  // main-process navigation (notification clicks)
  useEffect(() => api?.onNavigate((v) => { if ((VIEW_IDS as readonly string[]).includes(v)) nav.go(v as ViewId) }), [api, nav])

  // ⌘K / Ctrl+K focuses search
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        searchRef.current?.focus()
        searchRef.current?.select()
        setSearchOpen(true)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  const hits = useMemo<Hit[]>(() => {
    const s = q.trim().toLowerCase()
    if (!s) return []
    const m = (...xs: Array<string | null | undefined>) => xs.some((x) => x?.toLowerCase().includes(s))
    const out: Hit[] = []
    for (const d of devices) {
      if (m(d.name, d.ip, d.mac, d.vendor, d.hostname, d.model, d.type)) {
        out.push({ kind: 'device', id: d.mac, title: d.name, meta: `${d.ip} · ${d.type}`, ico: d.ico, run: () => nav.openDevice(d.mac) })
      }
    }
    for (const f of scan.findings) {
      if (m(f.id, f.title, f.system, f.ip)) out.push({ kind: 'finding', id: f.key, title: f.title, meta: `${f.id} · ${f.system}`, ico: 'bug', run: () => nav.openFinding(f.key) })
    }
    for (const e of threats.events.slice(0, 200)) {
      if (m(e.title, e.source, e.desc)) out.push({ kind: 'event', id: e.id, title: e.title, meta: `${e.source} · ${relTime(e.ts, now)}`, ico: 'threat', run: () => nav.go(e.status === 'resolved' ? 'threats' : 'alerts') })
    }
    return out.slice(0, 12)
  }, [q, devices, scan.findings, threats.events, nav, now])

  const pick = useCallback((h: Hit | undefined) => {
    if (!h) return
    h.run()
    setQ('')
    setSearchOpen(false)
    searchRef.current?.blur()
  }, [])

  const badge = (id: ViewId): { text: string; cls: string } | null => {
    if (id === 'threats') return threats.activeCount > 0 ? { text: String(threats.activeCount), cls: 'red' } : null
    if (id === 'alerts') return threats.openCount > 0 ? { text: String(threats.openCount), cls: 'warn' } : null
    if (id === 'network') return status.monitoring ? { text: 'Live', cls: '' } : { text: 'Off', cls: 'dim' }
    if (id === 'vulnerabilities') return scan.findings.length > 0 ? { text: String(scan.findings.length), cls: 'dim' } : null
    return null
  }

  const userName = app?.username ?? '—'
  const crumbDate = new Date(now).toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" })
  const scope = network.ssid ?? network.cidr ?? 'no network'

  return (
    <NavContext.Provider value={nav}>
      <div className="app" data-screen-label={"01 " + LABELS[view]}>
        {/* ------- Sidebar ------- */}
        <aside className="sidebar">
          <div className="brand">
            <div className="brand-mark"><span>V</span></div>
            <div>
              <div className="brand-name">VANTA</div>
              <div className="brand-sub">SEC · OPS</div>
            </div>
          </div>

          <nav className="nav-section">
            {NAV.map(n => {
              const b = badge(n.id)
              return (
                <div key={n.id} role="button" tabIndex={0} className={`nav-item ${view === n.id ? "active" : ""}`} onClick={() => nav.go(n.id)} onKeyDown={(e) => { if (e.key === 'Enter') nav.go(n.id) }}>
                  <Icon name={n.icon}/>
                  <span>{n.label}</span>
                  {b && <span className={`nav-badge ${b.cls}`}>{b.text}</span>}
                </div>
              )
            })}
          </nav>

          <div className="upsell">
            <h4>{status.nmapAvailable ? 'Deep scan ready' : 'Enable deep scan'}</h4>
            <p>{status.nmapAvailable
              ? `nmap ${status.nmapVersion ?? ''} detected — scans add service & version detection.`
              : 'Install nmap for service & version detection. Built-in probes are active meanwhile.'}</p>
            <button onClick={() => (status.nmapAvailable ? call(api?.scan.run({ profile: 'standard' })) : nav.go('help'))} disabled={scan.scanning}>
              {status.nmapAvailable ? (scan.scanning ? 'Scanning…' : 'Run deep scan') : 'How to install'}
            </button>
          </div>

          <div className="nav-section" style={{ marginTop: 0 }}>
            <div className={`nav-item ${view === 'help' ? 'active' : ''}`} role="button" tabIndex={0} onClick={() => nav.go("help")}><Icon name="help"/>Help & Support</div>
            <div className={`nav-item ${view === 'settings' ? 'active' : ''}`} role="button" tabIndex={0} onClick={() => nav.go("settings")}><Icon name="cog"/>Settings</div>
          </div>

          <div className="me">
            <div className="avatar">{initials(userName)}</div>
            <div style={{ flex: 1, minWidth: 0 }}>
              <div className="me-name">{userName}</div>
              <div className="me-mail" style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{app ? `${app.hostname} · ${app.platform}` : 'local agent'}</div>
            </div>
            <button className="btn ghost" style={{ padding: "5px 7px" }} title="Quit VANTA" aria-label="Quit VANTA" onClick={() => call(api?.app.quit())}><Icon name="logout" size={14}/></button>
          </div>
        </aside>

        {/* ------- Main ------- */}
        <main className="main">
          <div className="topbar">
            <div>
              <span className="crumb">{LABELS[view]}</span>
              <span className="crumb-sub">/ {scope} / {crumbDate}</span>
            </div>
            <div className="topbar-spacer"></div>
            <label className="search">
              <Icon name="search" size={13} style={{ color: "var(--ink-mute)" }}/>
              <input
                ref={searchRef}
                placeholder="Search anything…"
                value={q}
                onChange={(e) => { setQ(e.target.value); setSearchOpen(true) }}
                onFocus={() => setSearchOpen(true)}
                onBlur={() => setTimeout(() => setSearchOpen(false), 150)}
                onKeyDown={(e) => {
                  if (e.key === 'ArrowDown') { e.preventDefault(); setCursor((c) => Math.min(c + 1, hits.length - 1)) }
                  else if (e.key === 'ArrowUp') { e.preventDefault(); setCursor((c) => Math.max(c - 1, 0)) }
                  else if (e.key === 'Enter') pick(hits[cursor])
                  else if (e.key === 'Escape') { setQ(''); setSearchOpen(false); e.currentTarget.blur() }
                }}
                aria-label="Search devices, findings and alerts"
              />
              <span className="kbd">{app?.platform === 'darwin' || !app ? '⌘ K' : 'Ctrl K'}</span>
              {searchOpen && q.trim() && (
                <div className="search-results" onMouseDown={(e) => e.preventDefault()}>
                  {hits.length === 0 && <div className="empty" style={{ padding: 14 }}>No matches for “{q.trim()}”</div>}
                  {hits.map((h, i) => (
                    <div key={`${h.kind}:${h.id}`} className={`side-row ${i === cursor ? 'sel' : ''}`} onMouseEnter={() => setCursor(i)} onClick={() => pick(h)}>
                      <div className="conn-ico" style={{ width: 26, height: 26 }}><Icon name={h.ico} size={12}/></div>
                      <div style={{ flex: 1, minWidth: 0 }}>
                        <div className="name" style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{h.title}</div>
                        <div className="meta">{h.kind} · {h.meta}</div>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </label>
            <button className="runai" onClick={() => call(api?.scan.run({ profile: 'quick' }))} disabled={scan.scanning || !network.cidr} title="Quick vulnerability scan of every online device">
              <Icon name={scan.scanning ? 'refresh' : 'sparkle'} size={13} style={{ animation: scan.scanning ? 'spin 1s linear infinite' : 'none' }}/> {scan.scanning ? `Scanning${scan.progress ? ` ${scan.progress.done}/${scan.progress.total}` : '…'}` : 'Quick Scan'}
            </button>
          </div>

          <ErrorBoundary resetKey={view}>
            {view === "dashboard" && <DashboardView/>}
            {view === "network" && <NetworkView/>}
            {view === "exposure" && <ExposureView/>}
            {view === "vulnerabilities" && <VulnerabilitiesView/>}
            {view === "devices" && <DevicesView/>}
            {view === "threats" && <ThreatsView/>}
            {view === "alerts" && <AlertsView/>}
            {view === "help" && <HelpView/>}
            {view === "settings" && <SettingsView/>}
          </ErrorBoundary>
        </main>

        <ErrorBoundary resetKey={drawer ? JSON.stringify(drawer) : 'none'}>
          {drawer?.kind === 'device' && <DeviceDrawer key={drawer.mac} mac={drawer.mac}/>}
          {drawer?.kind === 'finding' && <FindingDrawer key={drawer.key} findingKey={drawer.key}/>}
        </ErrorBoundary>
      </div>
    </NavContext.Provider>
  )
}

function App() {
  return (
    <VantaProvider>
      <Shell/>
    </VantaProvider>
  )
}

export default App
