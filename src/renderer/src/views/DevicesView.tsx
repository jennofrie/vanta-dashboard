import { useState } from 'react'
import { Icon } from '../components/Icon'
import { useVanta, call } from '../context'
import { useNav } from '../nav'
import { relTime } from '../format'

export function DevicesView() {
  const { devices: list, network, status, ready, now, api } = useVanta()
  const nav = useNav()
  const [rescanning, setRescanning] = useState(false)
  const untrusted = list.filter((d) => !d.trusted && !d.isSelf)
  const rescan = () => {
    setRescanning(true)
    void api?.devices.rescan().catch(() => undefined).finally(() => setTimeout(() => setRescanning(false), 1500))
  }
  const busy = rescanning || status.sweeping

  return (
    <div className="content fade-in">
      <div className="vuln-grid">
        <div className="stat"><div className="num">{list.length}</div><div className="lbl">Total devices</div></div>
        <div className="stat"><div className="num" style={{ color: "var(--lime)" }}>{list.filter(d => d.online).length}</div><div className="lbl">Online</div></div>
        <div className="stat"><div className="num" style={{ color: "var(--ink-mute)" }}>{list.filter(d => !d.online).length}</div><div className="lbl">Offline</div></div>
        <div className="stat"><div className="num" style={untrusted.length ? { color: 'var(--amber)' } : undefined}>{untrusted.length}</div><div className="lbl">Untrusted</div></div>
      </div>

      <div className="card">
        <div className="card-head">
          <div>
            <div className="card-title">Connected Devices</div>
            <div className="card-sub">{[network.ssid ?? network.iface, network.cidr].filter(Boolean).join(' · ') || 'No active network'} · swept {relTime(status.lastSweepAt, now)}</div>
          </div>
          <button className="btn primary" onClick={rescan} disabled={busy}><Icon name="refresh" size={13} style={{ animation: busy ? 'spin 1s linear infinite' : 'none' }}/> {busy ? 'Sweeping…' : 'Rescan network'}</button>
        </div>

        {!ready && <div className="device-meta">Loading…</div>}
        {ready && list.length === 0 && <div className="empty">{status.lastError ?? 'Discovering devices on your network…'}</div>}
        <div className="dev-grid">
          {list.map((d) => (
            <div key={d.mac} className="device" onClick={() => nav.openDevice(d.mac)}>
              <div className="device-head">
                <div className="device-icon"><Icon name={d.ico} size={18}/></div>
                <div style={{ minWidth: 0 }}>
                  <div className="device-name" style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{d.name}</div>
                  <div className="device-meta">{d.type} · {d.role}</div>
                </div>
                <div style={{ marginLeft: "auto" }}>
                  <span className="dot" style={{ background: d.online ? "var(--lime)" : "var(--ink-mute)", boxShadow: d.online ? "0 0 0 3px oklch(0.88 0.22 135 / .15)" : "none" }}></span>
                </div>
              </div>
              <div className="device-stat">
                <span title="Reachability (from response latency)"><Icon name="wifi" size={11} style={{ verticalAlign: "-2px", color: d.online ? "var(--lime)" : "var(--ink-mute)" }}/> {d.online ? `${d.signal}%` : `Offline · ${relTime(d.lastSeen, now)}`}</span>
                <span>{d.ip}</span>
                {d.openFindings > 0 && <span style={{ color: d.worstSeverity === 'Critical' || d.worstSeverity === 'High' ? 'var(--red)' : 'var(--amber)' }}>{d.openFindings} issue{d.openFindings === 1 ? '' : 's'}</span>}
              </div>
              <div className="device-meta">MAC {d.mac}{d.privateMac ? ' · private' : d.vendor ? ` · ${d.vendor}` : ''}</div>
              <div className="device-actions" onClick={(e) => e.stopPropagation()}>
                {d.isSelf
                  ? <button disabled>This computer</button>
                  : <button onClick={() => call(api?.devices.update(d.mac, { trusted: !d.trusted }))}>{d.trusted ? "Untrust" : "Trust"}</button>}
                <button className="pri" onClick={() => nav.openDevice(d.mac)}>Manage</button>
              </div>
            </div>
          ))}

          {ready && (
            <div className="device add" onClick={rescan}>
              <div>
                <div style={{ width: 44, height: 44, borderRadius: 12, background: "var(--bg-2)", border: "1px dashed var(--border-2)", display: "grid", placeItems: "center", margin: "0 auto 10px" }}>
                  <Icon name={busy ? 'refresh' : 'plus'} size={20} style={{ animation: busy ? 'spin 1s linear infinite' : 'none' }}/>
                </div>
                <div style={{ fontSize: 13, fontWeight: 600 }}>Find new devices</div>
                <div className="device-meta" style={{ marginTop: 6 }}>Run a discovery sweep of {network.cidr ?? 'the LAN'} now</div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
