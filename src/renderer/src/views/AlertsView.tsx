import { useState } from 'react'
import { SEV_DOT, SEV_CLASS } from './constants'
import { useVanta, call } from '../context'
import { useNav, investigate } from '../nav'
import { relTime } from '../format'
import { SEVERITY_RANK } from '@shared/types'

type Tab = 'open' | 'acknowledged'

export function AlertsView() {
  const { threats, now, api } = useVanta()
  const nav = useNav()
  const [tab, setTab] = useState<Tab>('open')
  const list = threats.events
    .filter((e) => e.status === tab)
    .sort((a, b) => SEVERITY_RANK[b.sev] - SEVERITY_RANK[a.sev] || b.ts - a.ts)

  return (
    <div className="content fade-in">
      <div className="card">
        <div className="card-head">
          <div>
            <div className="card-title">Alerts & Incidents</div>
            <div className="card-sub">{threats.openCount} open · {threats.acknowledgedCount} acknowledged</div>
          </div>
          <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
            <div className="tabbar">
              <button className={tab === 'open' ? 'on' : ''} onClick={() => setTab('open')}>OPEN</button>
              <button className={tab === 'acknowledged' ? 'on' : ''} onClick={() => setTab('acknowledged')}>ACKED</button>
            </div>
            <button className="btn primary" disabled={threats.openCount === 0} onClick={() => call(api?.threats.acknowledgeAll())}>Acknowledge all</button>
          </div>
        </div>
        <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          {list.length === 0 && (
            <div className="empty">{tab === 'open' ? 'No open alerts. Everything new has been reviewed.' : 'Nothing acknowledged yet.'}</div>
          )}
          {list.map((t) => (
            <div key={t.id} style={{ display: "flex", gap: 14, padding: 14, borderRadius: 10, background: "var(--bg-2)", border: "1px solid var(--border)", alignItems: "center" }}>
              <span className={`dot ${SEV_DOT[t.sev] || ""}`} style={{ width: 8, height: 8, flex: '0 0 8px' }}></span>
              <div style={{ flex: 1, minWidth: 0 }}>
                <div style={{ fontWeight: 600, fontSize: 13 }}>{t.title}</div>
                <div className="mono" style={{ fontSize: 11, color: "var(--ink-mute)", marginTop: 2 }}>{t.source} · {t.desc} · {relTime(t.ts, now)}</div>
              </div>
              <span className={`sev ${SEV_CLASS[t.sev]}`}>{t.sev}</span>
              <button className="btn ghost" style={{ padding: "6px 10px" }} onClick={() => investigate(t, nav)}>Investigate</button>
              {t.status === 'open'
                ? <button className="btn" style={{ padding: "6px 10px" }} onClick={() => call(api?.threats.acknowledge([t.id]))} title={t.rule === 'NEW_DEVICE' ? 'Acknowledge and trust this device' : 'Acknowledge'}>Ack</button>
                : <button className="btn" style={{ padding: "6px 10px" }} onClick={() => call(api?.threats.resolve([t.id]))}>Resolve</button>}
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}
