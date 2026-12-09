import { useEffect, useState } from 'react'
import { Drawer, Section, Toggle } from '../components/Drawer'
import { Icon } from '../components/Icon'
import { useVanta, call } from '../context'
import { useNav } from '../nav'
import { fmtDateTime, relTime } from '../format'
import { SEV_CLASS } from './constants'
import type { Device, PresenceSession } from '@shared/types'

const DAY = 86_400_000

/** 7-day presence strip: one cell per 3 h, lit when the device was online. */
function PresenceStrip({ sessions, now }: { sessions: PresenceSession[]; now: number }) {
  const cells = 56
  const span = (7 * DAY) / cells
  const start = now - 7 * DAY
  const lit = Array.from({ length: cells }, (_, i) => {
    const a = start + i * span
    const b = a + span
    return sessions.some((s) => s.start < b && (s.end ?? now) > a)
  })
  return (
    <div style={{ display: 'grid', gridTemplateColumns: `repeat(${cells}, 1fr)`, gap: 2 }} title="Online history, last 7 days">
      {lit.map((on, i) => <i key={i} style={{ height: 14, borderRadius: 2, background: on ? 'var(--lime-soft)' : 'var(--bg-3)' }}></i>)}
    </div>
  )
}

export function DeviceDrawer({ mac }: { mac: string }) {
  const { devices, scan, now, api, settings } = useVanta()
  const nav = useNav()
  const d: Device | undefined = devices.find((x) => x.mac === mac)
  const [name, setName] = useState(d?.customName ?? '')
  const [notes, setNotes] = useState(d?.notes ?? '')
  const [sessions, setSessions] = useState<PresenceSession[]>([])
  const [confirmForget, setConfirmForget] = useState(false)

  useEffect(() => {
    let live = true
    void api?.devices.history(mac).then((s) => { if (live) setSessions(s) }).catch(() => undefined)
    return () => { live = false }
  }, [api, mac, d?.online])

  if (!d) {
    return <Drawer title="Device not found" onClose={nav.closeDrawer}><div className="empty">This device is no longer in the inventory.</div></Drawer>
  }
  const hostScan = scan.hosts.find((h) => h.mac === mac)
  const findings = scan.findings.filter((f) => f.mac === mac)
  const dirty = (name.trim() || null) !== (d.customName ?? null) || notes !== d.notes
  const save = () => call(api?.devices.update(mac, { customName: name.trim() || null, notes }))

  return (
    <Drawer
      title={<span style={{ display: 'flex', alignItems: 'center', gap: 10 }}><span className="conn-ico"><Icon name={d.ico} size={14}/></span>{d.name}</span>}
      sub={`${d.type} · ${d.ip} · ${d.online ? 'online' : `offline ${relTime(d.lastSeen, now)}`}`}
      onClose={nav.closeDrawer}
      footer={
        <>
          {!d.isSelf && (confirmForget
            ? <><button className="btn danger" onClick={() => { call(api?.devices.forget(mac)); nav.closeDrawer() }}>Confirm forget</button><button className="btn ghost" onClick={() => setConfirmForget(false)}>Cancel</button></>
            : <button className="btn danger" onClick={() => setConfirmForget(true)} title="Remove from inventory (it will be rediscovered if still present)"><Icon name="trash" size={12}/>Forget</button>)}
          <span style={{ flex: 1 }}></span>
          <button className="btn" onClick={() => call(api?.scan.run({ macs: [mac], profile: 'standard' }))} disabled={scan.scanning || !d.online}><Icon name="scan" size={12}/>Scan device</button>
          <button className="btn primary" onClick={save} disabled={!dirty}>Save</button>
        </>
      }
    >
      <Section title="Identity">
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          <input className="input" placeholder={d.hostname ?? 'Custom name'} value={name} maxLength={64} onChange={(e) => setName(e.target.value)} aria-label="Custom name"/>
          <textarea className="textarea" placeholder="Notes (owner, location, purpose…)" value={notes} maxLength={2000} onChange={(e) => setNotes(e.target.value)} aria-label="Notes"/>
          {!d.isSelf && (
            <div className="field" style={{ padding: 0, border: 0 }}>
              <div><div className="fl">Trusted</div><div className="fd">Trusted devices don't lower the health score.</div></div>
              <Toggle label="Trusted" on={d.trusted} onChange={(v) => call(api?.devices.update(mac, { trusted: v }))}/>
            </div>
          )}
          {!d.isSelf && (
            <div className="field" style={{ padding: 0, border: 0 }}>
              <div><div className="fl">Ignore tripwires</div><div className="fd">For monitoring tools you run that scan the network on purpose.</div></div>
              <Toggle label="Ignore tripwires" on={settings.canary.ignoreMacs.includes(mac)}
                onChange={(v) => call(api?.settings.update({ canary: { ignoreMacs: v ? [...settings.canary.ignoreMacs, mac] : settings.canary.ignoreMacs.filter((m) => m !== mac) } }))}/>
            </div>
          )}
        </div>
      </Section>

      <Section title="Details">
        <div className="kv-list" style={{ gridTemplateColumns: '1fr' }}>
          <div className="kv"><span className="k">MAC</span><span className="v">{d.mac}{d.privateMac ? ' (private)' : ''}</span></div>
          <div className="kv"><span className="k">Vendor</span><span className="v">{d.vendor ?? '—'}</span></div>
          {d.model && <div className="kv"><span className="k">Model</span><span className="v">{d.model}</span></div>}
          {d.os && <div className="kv"><span className="k">OS</span><span className="v">{d.os}</span></div>}
          <div className="kv"><span className="k">Hostname</span><span className="v">{d.hostname ?? '—'}</span></div>
          <div className="kv"><span className="k">Classified as</span><span className="v">{d.type} · {Math.round(d.classConfidence * 100)}%</span></div>
          <div className="kv"><span className="k">Latency</span><span className="v">{d.latencyMs !== null && d.online ? `${d.latencyMs} ms` : '—'}</span></div>
          <div className="kv"><span className="k">Uptime (24h)</span><span className="v">{d.uptime24h === null ? 'collecting…' : `${d.uptime24h}%`}</span></div>
          <div className="kv"><span className="k">First seen</span><span className="v">{fmtDateTime(d.firstSeen)}</span></div>
          <div className="kv"><span className="k">Last seen</span><span className="v">{fmtDateTime(d.lastSeen)}</span></div>
        </div>
        {d.classEvidence.length > 0 && <div className="card-sub" style={{ marginTop: 8 }}>evidence: {d.classEvidence.join(' · ')}</div>}
      </Section>

      <Section title="Presence · 7 days">
        <PresenceStrip sessions={sessions} now={now}/>
      </Section>

      {d.services.length > 0 && (
        <Section title="Advertised services">
          <div className="tag-row">{d.services.map((s) => <span key={s} className="pill">{s}</span>)}</div>
        </Section>
      )}

      <Section title={`Open ports${hostScan ? ` · scanned ${relTime(hostScan.scannedAt, now)}` : ''}`}>
        {!hostScan ? <div className="card-sub">Not scanned yet.</div> : hostScan.openPorts.length === 0 ? <div className="card-sub">No open TCP ports in the scanned set.</div> : (
          <div className="side-list">
            {hostScan.openPorts.map((p) => (
              <div key={p.port} className="side-row" style={{ cursor: 'default' }}>
                <span className="mono" style={{ width: 54, color: 'var(--ink)' }}>{p.port}</span>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div className="name">{[p.service, p.product, p.version].filter(Boolean).join(' · ') || 'unknown'}</div>
                  {p.banner && <div className="meta" style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{p.banner}</div>}
                </div>
                {p.tls && <span className="pill" title={`${p.tls.protocol ?? ''} · ${p.tls.subject ?? ''}`}>TLS</span>}
              </div>
            ))}
          </div>
        )}
      </Section>

      <Section title={`Findings · ${findings.length}`}>
        {findings.length === 0 ? <div className="card-sub">{hostScan ? 'No open findings.' : '—'}</div> : (
          <div className="side-list">
            {findings.map((f) => (
              <div key={f.key} className="side-row" onClick={() => nav.openFinding(f.key)}>
                <span className={`sev ${SEV_CLASS[f.severity]}`}>{f.severity}</span>
                <div style={{ flex: 1, minWidth: 0 }}><div className="name">{f.title}</div><div className="meta">{f.id}{f.port ? ` · ${f.port}/tcp` : ''}</div></div>
                <Icon name="chevron" size={12}/>
              </div>
            ))}
          </div>
        )}
      </Section>
    </Drawer>
  )
}

export function FindingDrawer({ findingKey }: { findingKey: string }) {
  const { scan, now } = useVanta()
  const nav = useNav()
  const f = scan.findings.find((x) => x.key === findingKey)
  if (!f) {
    return <Drawer title="Finding resolved" onClose={nav.closeDrawer}><div className="empty">This finding is no longer present — it was fixed or the host changed.</div></Drawer>
  }
  return (
    <Drawer
      title={f.title}
      sub={`${f.id} · ${f.system} · ${f.ip}${f.port ? `:${f.port}` : ''}`}
      onClose={nav.closeDrawer}
      footer={<button className="btn" onClick={() => nav.openDevice(f.mac)}><Icon name="device" size={12}/>Open device</button>}
    >
      <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
        <span className={`sev ${SEV_CLASS[f.severity]}`}>{f.severity}</span>
        <span className="pill mono">{f.category === 'cve' ? `CVSS ${f.score}` : `risk ${f.score}`}</span>
        <span className="pill mono">{f.patch}</span>
        {f.exploited && <span className="sev crit">Actively exploited</span>}
        <span className="card-sub" style={{ marginLeft: 'auto' }}>first seen {relTime(f.firstSeen, now)}</span>
      </div>
      {f.exploited && (
        <Section title="Exploited in the wild">
          <div className="prose">
            CISA added {f.exploited.cve} to its Known Exploited Vulnerabilities catalog on {f.exploited.dateAdded}
            {f.exploited.ransomware ? ' and reports its use in ransomware campaigns' : ''}. Treat it as urgent.
            {f.exploited.requiredAction ? ` Required action: ${f.exploited.requiredAction}` : ''}
          </div>
        </Section>
      )}
      <Section title="What it means"><div className="prose">{f.description}</div></Section>
      <Section title="Evidence"><div className="prose mono" style={{ fontSize: 11.5 }}>{f.evidence}</div></Section>
      <Section title="How to fix"><div className="prose">{f.remediation}</div></Section>
      {f.references.length > 0 && (
        <Section title="References">
          <div className="side-list">
            {f.references.map((r) => (
              <a key={r} className="side-row" href={r} target="_blank" rel="noreferrer noopener" style={{ color: 'var(--blue)', textDecoration: 'none' }}>
                <Icon name="external" size={12}/><span className="mono" style={{ fontSize: 11, overflow: 'hidden', textOverflow: 'ellipsis' }}>{r}</span>
              </a>
            ))}
          </div>
        </Section>
      )}
    </Drawer>
  )
}
