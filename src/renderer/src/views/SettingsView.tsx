import { useState, type ReactNode } from 'react'
import { Icon } from '../components/Icon'
import { Toggle } from '../components/Drawer'
import { useVanta, call } from '../context'
import { PROFILE_LABEL } from './constants'
import { SEVERITIES, type DeepPartial, type ReportFormat, type ScanProfile, type Settings, type Severity } from '@shared/types'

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

export function SettingsView() {
  const { settings: s, status, app, api } = useVanta()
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
