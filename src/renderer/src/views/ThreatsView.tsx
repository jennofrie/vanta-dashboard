import { useState } from 'react'
import { SEV_DOT, SEV_CLASS, SEVERITY_FILTERS, type SeverityFilter } from './constants'
import { useVanta } from '../context'
import { useNav, investigate } from '../nav'
import { relTime } from '../format'

export function ThreatsView() {
  const { threats, now } = useVanta()
  const nav = useNav()
  const events = threats.events
  const [sev, setSev] = useState<SeverityFilter>("All")
  const filtered = sev === "All" ? events : events.filter(t => t.sev === sev)
  return (
    <div className="content fade-in">
      <div className="vuln-grid">
        <div className="stat"><div className="num" style={{ color: "var(--red)" }}>{events.filter(t=>t.sev==="Critical").length}</div><div className="lbl">Critical</div></div>
        <div className="stat"><div className="num" style={{ color: "var(--amber)" }}>{events.filter(t=>t.sev==="High").length}</div><div className="lbl">High</div></div>
        <div className="stat"><div className="num">{events.filter(t=>t.sev==="Medium").length}</div><div className="lbl">Medium</div></div>
        <div className="stat"><div className="num">{events.filter(t=>t.sev==="Low").length}</div><div className="lbl">Low</div></div>
      </div>

      <div className="card">
        <div className="card-head">
          <div>
            <div className="card-title">Live Threat Feed</div>
            <div className="card-sub">streaming · live · {threats.lastUpdated ? `last event ${relTime(threats.lastUpdated, now)}` : 'no events yet'}</div>
          </div>
          <div className="filter-bar">
            {SEVERITY_FILTERS.map(s => (
              <button key={s} className={`chip ${sev === s ? "on" : ""}`} onClick={() => setSev(s)}>{s}</button>
            ))}
          </div>
        </div>
        <div style={{ display: "grid", gridTemplateColumns: "18px 80px 1fr 110px 110px 80px", gap: 14, padding: "0 12px 10px", borderBottom: "1px solid var(--border)", fontSize: 10.5, color: "var(--ink-mute)", textTransform: "uppercase", letterSpacing: ".1em" }}>
          <span></span><span>Source</span><span>Event</span><span>Zone</span><span>Severity</span><span>Time</span>
        </div>
        {filtered.length === 0 && (
          <div className="empty">
            {events.length ? `No ${sev.toLowerCase()} events.` : 'Monitoring your network — events appear here when something changes.'}
          </div>
        )}
        {filtered.map((t) => (
          <div key={t.id} className="thr-row" onClick={() => investigate(t, nav)} style={t.status === 'resolved' ? { opacity: 0.6 } : undefined}>
            <span className={`dot ${SEV_DOT[t.sev] || ""}`}></span>
            <span className="src" style={{ overflow: 'hidden', textOverflow: 'ellipsis' }} title={t.source}>{t.source}</span>
            <div style={{ minWidth: 0 }}>
              <div className="ttl">{t.title}{t.status !== 'open' && <span className="mono" style={{ fontSize: 10, color: 'var(--ink-mute)', marginLeft: 8 }}>{t.status.toUpperCase()}</span>}</div>
              <div className="desc mono">{t.desc}</div>
            </div>
            <span className="mono" style={{ fontSize: 11.5, color: "var(--ink-dim)" }}>{t.region}</span>
            <span><span className={`sev ${SEV_CLASS[t.sev]}`}>{t.sev}</span></span>
            <span className="mono" style={{ fontSize: 11, color: "var(--ink-mute)" }} title={new Date(t.ts).toLocaleString()}>{relTime(t.ts, now)}</span>
          </div>
        ))}
      </div>
    </div>
  )
}
