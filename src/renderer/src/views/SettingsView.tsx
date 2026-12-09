import { useState, type ReactNode } from 'react'
import { Icon } from '../components/Icon'
import { Toggle } from '../components/Drawer'
import { useVanta, call } from '../context'
import { PROFILE_LABEL } from './constants'
import { DEFAULT_CANARY_PORTS, SEVERITIES, type DeepPartial, type ReportFormat, type ScanProfile, type Settings, type Severity } from '@shared/types'
import { relTime } from '../format'

function Field({ label, desc, children }: { label: string; desc?: ReactNode; children: ReactNode }) {
  return (
    <div className="field">
      <div>
        <div className="fl">{label}</div>
        {desc && <div className="fd">{desc}</div>}
      </div>
      {children}
    </div>
  )
}

function NumberSelect({ value, options, onChange, unit }: { value: number; options: number[]; onChange: (v: number) => void; unit: (v: number) => string }) {
  const opts = options.includes(value) ? options : [...options, value].sort((a, b) => a - b)
  return (
    <select className="select" value={value} onChange={(e) => onChange(Number(e.target.value))}>
      {opts.map((o) => <option key={o} value={o}>{unit(o)}</option>)}
    </select>
  )
}

/** Text input that commits on blur / Enter, so every keystroke is not an IPC round trip. */
function TextSetting({ value, onCommit, placeholder, type = 'text', label }: { value: string; onCommit: (v: string) => void; placeholder: string; type?: string; label: string }) {
  // A draft tied to the value it was started from: an external change to `value` discards it.
  const [st, setSt] = useState({ base: value, draft: value })
  const draft = st.base === value ? st.draft : value
  const setDraft = (d: string) => setSt({ base: value, draft: d })
  return (
    <input className="input" style={{ width: 260 }} type={type} value={draft} placeholder={placeholder} aria-label={label} spellCheck={false}
      onChange={(e) => setDraft(e.target.value)} onBlur={() => draft !== value && onCommit(draft)}
      onKeyDown={(e) => { if (e.key === 'Enter') (e.target as HTMLInputElement).blur() }}/>
  )
}

function parsePorts(text: string): number[] {
  return text.split(/[\s,]+/).map((x) => Number(x)).filter((n) => Number.isInteger(n) && n >= 1024 && n <= 65535)
}

export function SettingsView() {
  const { settings: s, status, app, api, intel, canary, devices, now } = useVanta()
  const [testResult, setTestResult] = useState<string | null>(null)
  const testIntegrations = () => {
    setTestResult('Sending…')
    void api?.integrations.test().then((r) => setTestResult(`${r.ok ? 'Delivered' : 'Failed'} · ${r.detail}`)).catch((e: unknown) => setTestResult(`Failed · ${String(e)}`))
  }
  const ignored = s.canary.ignoreMacs.map((m) => devices.find((d) => d.mac === m)?.name ?? m)
  const [confirmClear, setConfirmClear] = useState(false)
  const [exported, setExported] = useState<string | null>(null)
  const set = (patch: DeepPartial<Settings>) => call(api?.settings.update(patch))
  const exportAs = (format: ReportFormat) => {
    void api?.report.export(format).then((r) => setExported(r.saved ? `Saved to ${r.path}` : null)).catch((e: unknown) => setExported(`Export failed: ${String(e)}`))
  }

  return (
    <div className="content fade-in">
      <div className="settings-grid">
        <div className="card">
          <div className="card-head"><div><div className="card-title">Monitoring</div><div className="card-sub">discovery sweep of the active subnet only</div></div></div>
          <Field label="Sweep interval" desc="How often VANTA re-discovers devices. Shorter intervals detect changes faster.">
            <NumberSelect value={s.sweepIntervalSec} options={[30, 60, 120, 300, 600, 1800]} onChange={(v) => set({ sweepIntervalSec: v })} unit={(v) => (v < 60 ? `${v} s` : `${v / 60} min`)}/>
          </Field>
          <Field label="Offline after" desc="Missed sweeps before a device is marked offline (prevents flapping for sleeping phones).">
            <NumberSelect value={s.offlineAfterMissedSweeps} options={[1, 2, 3, 5, 10]} onChange={(v) => set({ offlineAfterMissedSweeps: v })} unit={(v) => `${v} sweep${v === 1 ? '' : 's'}`}/>
          </Field>
          <Field label="NetBIOS names" desc="UDP/137 name queries (also primes the ARP cache so silent devices are found).">
            <Toggle label="NetBIOS" on={s.discovery.netbios} onChange={(v) => set({ discovery: { netbios: v } })}/>
          </Field>
          <Field label="mDNS / Bonjour" desc="Listens for AirPlay, Chromecast, printers, HomeKit and other advertised services.">
            <Toggle label="mDNS" on={s.discovery.mdns} onChange={(v) => set({ discovery: { mdns: v } })}/>
          </Field>
          <Field label="SSDP / UPnP" desc="Asks smart TVs, routers and media devices to describe themselves (model, manufacturer).">
            <Toggle label="SSDP" on={s.discovery.ssdp} onChange={(v) => set({ discovery: { ssdp: v } })}/>
          </Field>
          <Field label="Reverse DNS" desc="Looks up names via your router's DNS only — never a public resolver.">
            <Toggle label="Reverse DNS" on={s.discovery.reverseDns} onChange={(v) => set({ discovery: { reverseDns: v } })}/>
          </Field>
        </div>

        <div className="card">
          <div className="card-head"><div><div className="card-title">Scanning</div><div className="card-sub">vulnerability assessment of your devices</div></div></div>
          <Field label="Default profile" desc="Quick ≈ 34 common ports · Standard ≈ 130 ports · Extended = 1–1024 plus common high ports.">
            <select className="select" value={s.scanProfile} onChange={(e) => set({ scanProfile: e.target.value as ScanProfile })}>
              {(['quick', 'standard', 'extended'] as const).map((p) => <option key={p} value={p}>{PROFILE_LABEL[p]}</option>)}
            </select>
          </Field>
          <Field label="Automatic scan" desc="Run a full scan on a schedule.">
            <NumberSelect value={s.autoScanIntervalMin} options={[0, 60, 360, 720, 1440]} onChange={(v) => set({ autoScanIntervalMin: v })} unit={(v) => (v === 0 ? 'Off' : v < 60 ? `${v} min` : `Every ${v / 60} h`)}/>
          </Field>
          <Field label="Scan new devices" desc="Quick-scan a device as soon as it joins the network.">
            <Toggle label="Scan new devices" on={s.scanNewDevices} onChange={(v) => set({ scanNewDevices: v })}/>
          </Field>
          <Field label="Service probes" desc="Read service banners (SSH, HTTP, FTP, Redis, MQTT…) to identify versions and unauthenticated services.">
            <Toggle label="Service probes" on={s.serviceProbes} onChange={(v) => set({ serviceProbes: v })}/>
          </Field>
          <Field label="TLS checks" desc="Certificate expiry, self-signed certificates and deprecated TLS 1.0/1.1.">
            <Toggle label="TLS checks" on={s.tlsChecks} onChange={(v) => set({ tlsChecks: v })}/>
          </Field>
          <Field label="Use nmap when installed" desc={status.nmapAvailable ? `Detected nmap ${status.nmapVersion ?? ''} — runs unprivileged -sV on open ports only.` : 'nmap not found on PATH. Install it for deeper service/version detection (see Help).'}>
            <Toggle label="Use nmap" on={s.useNmap} onChange={(v) => set({ useNmap: v })}/>
          </Field>
        </div>

        <div className="card">
          <div className="card-head"><div><div className="card-title">Notifications</div><div className="card-sub">desktop alerts</div></div></div>
          <Field label="Desktop notifications" desc="Shown for new alerts at or above the threshold below. Clicking one opens Alerts.">
            <Toggle label="Notifications" on={s.notifications.enabled} onChange={(v) => set({ notifications: { enabled: v } })}/>
          </Field>
          <Field label="Minimum severity">
            <select className="select" value={s.notifications.minSeverity} disabled={!s.notifications.enabled} onChange={(e) => set({ notifications: { minSeverity: e.target.value as Severity } })}>
              {SEVERITIES.map((v) => <option key={v} value={v}>{v} and above</option>)}
            </select>
          </Field>
        </div>

        <div className="card">
          <div className="card-head"><div><div className="card-title">Internet exposure & tripwires</div><div className="card-sub">router edge audit and decoy listeners</div></div></div>
          <Field label="Router audit" desc="Read-only UPnP / NAT-PMP queries to your router: forwarded ports, external address, NAT type. Never changes router settings.">
            <Toggle label="Router audit" on={s.edge.enabled} onChange={(v) => set({ edge: { enabled: v } })}/>
          </Field>
          <Field label="Audit interval" desc="New port mappings raise an alert at the next audit.">
            <NumberSelect value={s.edge.intervalMin} options={[5, 15, 30, 60, 360]} onChange={(v) => set({ edge: { intervalMin: v } })} unit={(v) => (v < 60 ? `${v} min` : `${v / 60} h`)}/>
          </Field>
          <Field label="Tripwires" desc={<>Decoy ports on this computer. Any device connecting to one is probing your network. {canary.listening.length ? `Armed on ${canary.listening.join(', ')}.` : ''} Your OS firewall may ask once to allow incoming connections.</>}>
            <Toggle label="Tripwires" on={s.canary.enabled} onChange={(v) => set({ canary: { enabled: v } })}/>
          </Field>
          <Field label="Tripwire ports" desc={`1024–65535, comma separated. Default ${DEFAULT_CANARY_PORTS.join(', ')}.${canary.failed.length ? ` Skipped: ${canary.failed.map((f) => `${f.port} (${f.reason})`).join(', ')}.` : ''}`}>
            <TextSetting label="Tripwire ports" value={s.canary.ports.join(', ')} placeholder={DEFAULT_CANARY_PORTS.join(', ')} onCommit={(v) => set({ canary: { ports: parsePorts(v) } })}/>
          </Field>
          <Field label="Ignored devices" desc={ignored.length ? `Not alerted: ${ignored.join(', ')}.` : 'Monitoring tools you run (a NAS doing network scans, Home Assistant) can be ignored from the device drawer.'}>
            {s.canary.ignoreMacs.length > 0 ? <button className="btn ghost" onClick={() => set({ canary: { ignoreMacs: [] } })}>Clear</button> : <span></span>}
          </Field>
        </div>

        <div className="card">
          <div className="card-head"><div><div className="card-title">Threat intelligence</div><div className="card-sub">downloaded only when you ask</div></div></div>
          <Field label="Known Exploited Vulnerabilities" desc={intel.kevUpdatedAt ? `${intel.kevCount} CVEs · catalog ${intel.kevCatalogVersion ?? '—'} · updated ${relTime(intel.kevUpdatedAt, now)}. Findings and your router model are flagged when attackers actively exploit them.` : 'CISA\'s catalog of vulnerabilities exploited in the wild. One HTTPS request to www.cisa.gov; nothing about your network is sent.'}>
            <button className="btn" disabled={intel.updating} onClick={() => call(api?.intel.updateKev())}><Icon name="download" size={12}/>{intel.updating ? 'Updating…' : intel.kevUpdatedAt ? 'Update' : 'Download'}</button>
          </Field>
          {intel.error && <div className="banner" style={{ marginTop: 8 }}><Icon name="threat" size={14}/>{intel.error}</div>}
        </div>

        <div className="card">
          <div className="card-head"><div><div className="card-title">Integrations</div><div className="card-sub">off unless you add an endpoint you control</div></div></div>
          <Field label="Webhook URL" desc="POSTs JSON for new alerts (Home Assistant, n8n, your own server).">
            <TextSetting label="Webhook URL" value={s.integrations.webhookUrl} placeholder="https://…" onCommit={(v) => set({ integrations: { webhookUrl: v } })}/>
          </Field>
          <Field label="Webhook secret" desc="Optional. Adds an X-Vanta-Signature: sha256=<HMAC> header so the receiver can verify the sender.">
            <TextSetting label="Webhook secret" type="password" value={s.integrations.webhookSecret} placeholder="none" onCommit={(v) => set({ integrations: { webhookSecret: v } })}/>
          </Field>
          <Field label="ntfy topic URL" desc="Push notifications to your phone via ntfy.sh or a self-hosted ntfy server.">
            <TextSetting label="ntfy topic URL" value={s.integrations.ntfyUrl} placeholder="https://ntfy.sh/your-topic" onCommit={(v) => set({ integrations: { ntfyUrl: v } })}/>
          </Field>
          <Field label="Minimum severity">
            <select className="select" value={s.integrations.minSeverity} onChange={(e) => set({ integrations: { minSeverity: e.target.value as Severity } })}>
              {SEVERITIES.map((v) => <option key={v} value={v}>{v} and above</option>)}
            </select>
          </Field>
          <Field label="Test delivery" desc={testResult ?? 'Sends a sample alert to each configured endpoint.'}>
            <button className="btn" disabled={!s.integrations.webhookUrl && !s.integrations.ntfyUrl} onClick={testIntegrations}><Icon name="play" size={10}/>Send test</button>
          </Field>
        </div>

        <div className="card">
          <div className="card-head"><div><div className="card-title">Background</div><div className="card-sub">keep watching with the window closed</div></div></div>
          <Field label="Run in background" desc="Closing the window keeps VANTA monitoring from the system tray / menu bar. Quit from the tray menu.">
            <Toggle label="Run in background" on={s.background.runInBackground} onChange={(v) => set({ background: { runInBackground: v } })}/>
          </Field>
          <Field label="Launch at login" desc={app?.platform === 'linux' ? 'Not available on Linux yet: add VANTA to your desktop\'s startup applications.' : 'Start VANTA when you sign in.'}>
            <Toggle label="Launch at login" on={s.background.launchAtLogin} onChange={(v) => set({ background: { launchAtLogin: v } })}/>
          </Field>
        </div>

        <div className="card">
          <div className="card-head"><div><div className="card-title">Data & privacy</div><div className="card-sub">everything stays on this computer</div></div></div>
          <Field label="History retention" desc="Older events, scans and presence history are pruned automatically. Open alerts are always kept.">
            <NumberSelect value={s.retentionDays} options={[7, 30, 90, 180, 365]} onChange={(v) => set({ retentionDays: v })} unit={(v) => `${v} days`}/>
          </Field>
          <Field label="Export report" desc={exported ?? 'Findings, devices and recent events.'}>
            <div style={{ display: 'flex', gap: 6 }}>
              {(['html', 'csv', 'json'] as const).map((f) => <button key={f} className="btn" style={{ padding: '6px 10px' }} onClick={() => exportAs(f)}><Icon name="download" size={12}/>{f.toUpperCase()}</button>)}
            </div>
          </Field>
          <Field label="Clear all data" desc="Deletes devices, events, findings and history. Settings are kept. A fresh baseline is taken on the next sweep.">
            {confirmClear
              ? <div style={{ display: 'flex', gap: 6 }}>
                  <button className="btn danger" onClick={() => { call(api?.data.clear()); setConfirmClear(false) }}><Icon name="trash" size={12}/>Confirm</button>
                  <button className="btn ghost" onClick={() => setConfirmClear(false)}>Cancel</button>
                </div>
              : <button className="btn danger" onClick={() => setConfirmClear(true)}><Icon name="trash" size={12}/>Clear…</button>}
          </Field>
          <Field label="About" desc={app ? <>VANTA {app.version} · {app.platform} · data in <span className="mono">{app.dataDir}</span></> : '—'}>
            <span></span>
          </Field>
        </div>
      </div>
    </div>
  )
}
