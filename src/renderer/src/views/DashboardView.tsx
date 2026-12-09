import { useMemo, useState } from 'react'
import { Icon } from '../components/Icon'
import { HealthGauge, ThreatForecast, NetActivity, type ActivityWindow } from '../components/charts'
import { useVanta, call } from '../context'
import { useNav } from '../nav'
import { computeHealthScore } from '../health'
import { buildForecast } from '../forecast'
import { relTime, fmtDuration } from '../format'
import { SEV_CLASS } from './constants'
import type { Device } from '@shared/types'

type SystemFilter = 'All systems' | 'At risk' | 'Untrusted' | 'Offline'
const FILTERS: SystemFilter[] = ['All systems', 'At risk', 'Untrusted', 'Offline']
const WINDOWS: ActivityWindow[] = ['ALL', '1H', '1D', '7D', '1M']

function applyFilter(list: Device[], f: SystemFilter): Device[] {
  if (f === 'At risk') return list.filter((d) => d.openFindings > 0)
  if (f === 'Untrusted') return list.filter((d) => !d.trusted && !d.isSelf)
  if (f === 'Offline') return list.filter((d) => !d.online)
  return list
}

export function DashboardView() {
  const { devices, stats, scan, threats, network, status, now, api } = useVanta()
  const nav = useNav()
  const [systemFilter, setSystemFilter] = useState<SystemFilter>('All systems')
  const [refreshing, setRefreshing] = useState(false)
  const [win, setWin] = useState<ActivityWindow>('ALL')
  const [forecastAt, setForecastAt] = useState(now)

  const healthScore = useMemo(() => computeHealthScore(scan.findings, threats, devices), [scan.findings, threats, devices])
  const forecastData = useMemo(() => buildForecast(threats.events, Math.max(now, forecastAt)), [threats.events, now, forecastAt])
  const here = devices
  const filtered = applyFilter(here, systemFilter)
  const rows = filtered.slice(0, 5)
  const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 }
  for (const f of scan.findings) counts[f.severity]++

  const insight = (() => {
    if (status.lastError) return status.lastError
    if (counts.Critical + counts.High > 0) {
      const top = scan.findings[0]!
      return `${counts.Critical + counts.High} high-impact finding${counts.Critical + counts.High === 1 ? '' : 's'} — worst: ${top.title} on ${top.system}. Open Vulnerabilities for remediation steps.`
    }
    if (threats.openCount > 0) return `${threats.openCount} open alert${threats.openCount === 1 ? '' : 's'} need review. Acknowledge expected changes so VANTA learns your baseline.`
    if (!scan.lastScanAt) return 'No vulnerability scan yet. Run a scan to check every device for exposed services, weak TLS and known CVEs.'
    const today = forecastData.at(-1)
    if (today && today.actual > today.predicted + 2) return `Event volume today (${today.actual}) is above the 7-day baseline (${today.predicted}). Check the Threats feed.`
    return `${here.filter((d) => d.online).length} devices online, ${scan.findings.length} open finding${scan.findings.length === 1 ? '' : 's'}. Activity is within the 7-day baseline.`
  })()

  const runScan = () => call(api?.scan.run())
  const scanLabel = scan.scanning
    ? `Scanning${scan.progress ? ` ${scan.progress.done}/${scan.progress.total}` : '…'}`
    : 'Run Scan'

  return (
    <div className="content fade-in">
      {/* Row 1: Health + Forecast */}
      <div className="grid-2">
        <div className="card">
          <div className="card-head">
            <div>
              <div className="card-title">System Health</div>
              <div className="card-sub">Last scan · {relTime(scan.lastScanAt, now)}</div>
            </div>
            <button className="btn" onClick={runScan} disabled={scan.scanning || !network.cidr}>
              <Icon name="scan" size={13}/> {scanLabel}
            </button>
          </div>

          <div className="metric-row">
            <div className="metric">
              <div className="metric-ico" style={{ color: "var(--lime)" }}><Icon name="cpu" size={11}/></div>
              <div className="metric-val">{stats.rxMbps}</div>
              <div className="metric-lbl">RX Mb/s</div>
            </div>
            <div className="metric">
              <div className="metric-ico" style={{ color: "var(--blue)" }}><Icon name="ram" size={11}/></div>
              <div className="metric-val">{stats.txMbps}</div>
              <div className="metric-lbl">TX Mb/s</div>
            </div>
            <div className="metric">
              <div className="metric-ico" style={{ color: "var(--violet)" }}><Icon name="disk" size={11}/></div>
              <div className="metric-val">{here.filter((d) => d.online).length}</div>
              <div className="metric-lbl">Devices</div>
            </div>
          </div>

          <HealthGauge value={healthScore} size={250}/>

          <div className="kv-list">
            <div className="kv"><span className="k">Monitoring</span><span className={`v ${status.monitoring ? 'ok' : 'warn'}`}>● {status.monitoring ? (status.sweeping ? 'Sweeping' : 'Active') : 'Paused'}</span></div>
            <div className="kv"><span className="k">Interface</span><span className="v">{network.ssid ?? network.iface ?? '—'}</span></div>
            <div className="kv"><span className="k">Subnet</span><span className="v">{network.cidr ?? '—'}</span></div>
            <div className="kv"><span className="k">Gateway</span><span className="v">{network.gatewayIp ?? '—'}</span></div>
            <div className="kv"><span className="k">DNS</span><span className="v">{network.dnsServers[0] ?? '—'}{network.dnsServers.length > 1 ? ` +${network.dnsServers.length - 1}` : ''}</span></div>
            <div className="kv"><span className="k">Deep scan</span><span className={`v ${status.nmapAvailable ? 'ok' : 'warn'}`}>{status.nmapAvailable ? `nmap ${status.nmapVersion ?? ''}`.trim() : 'Built-in'}</span></div>
            <div className="kv"><span className="k">Open findings</span><span className={`v ${counts.Critical + counts.High ? 'bad' : scan.findings.length ? 'warn' : 'ok'}`}>{scan.findings.length}</span></div>
            <div className="kv"><span className="k">Last sweep</span><span className="v">{relTime(status.lastSweepAt, now)}{status.lastSweepMs ? ` · ${fmtDuration(status.lastSweepMs)}` : ''}</span></div>
          </div>
        </div>

        <div className="card">
          <div className="card-head">
            <div>
              <div className="card-title">Threat Trend</div>
              <div className="card-sub">15-day rolling · live baseline</div>
            </div>
            <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
              <div className="legend">
                <span><i style={{ background: "oklch(0.88 0.22 135)" }}></i>Actual</span>
                <span><i style={{ background: "oklch(0.72 0.10 250)", outline: "1px dashed oklch(0.72 0.10 250)" }}></i>Predicted</span>
              </div>
              <button className="btn ghost" onClick={() => {
                setRefreshing(true)
                setForecastAt(Date.now())
                void api?.threats.current().finally(() => setTimeout(() => setRefreshing(false), 400))
                if (!api) setRefreshing(false)
              }}>
                <Icon name="refresh" size={13} style={{ animation: refreshing ? "spin 1s linear" : "none" }}/> Refresh
              </button>
            </div>
          </div>
          <ThreatForecast data={forecastData}/>
          <div className="insight">
            <span className="tag">⚡ Insight</span>
            <span>{insight}</span>
          </div>
        </div>
      </div>

      {/* Row 2: Connected Systems + Network Activity */}
      <div className="grid-2b">
        <div className="card">
          <div className="card-head">
            <div>
              <div className="card-title">Connected Systems</div>
              <div className="card-sub">{rows.length} of {filtered.length} visible</div>
            </div>
            <div className="filter-bar">
              <button className="chip" onClick={() => setSystemFilter(FILTERS[(FILTERS.indexOf(systemFilter) + 1) % FILTERS.length]!)}>
                <Icon name="filter" size={11}/> View: {systemFilter}
              </button>
              <button className="chip" onClick={() => nav.go('devices')} aria-label="All devices"><Icon name="more" size={11}/></button>
            </div>
          </div>
          <table className="systems">
            <thead><tr>
              <th>Connector</th><th>Workload</th><th>Security score</th><th>Threats</th><th>Patches</th><th></th>
            </tr></thead>
            <tbody>
              {rows.map((d) => {
                const score = d.securityScore
                const worst = d.worstSeverity
                const barCls = worst === 'Critical' || worst === 'High' ? 'red' : worst === 'Medium' ? 'warn' : ''
                const patchText = score === null ? 'Not scanned' : d.openFindings > 0 ? `${d.openFindings} finding${d.openFindings === 1 ? '' : 's'}` : 'Clear'
                const patchColor = score === null ? 'var(--ink-mute)' : d.openFindings > 0 ? 'var(--amber)' : 'var(--lime)'
                return (
                  <tr key={d.mac} onClick={() => nav.openDevice(d.mac)} style={{ cursor: 'pointer' }}>
                    <td><div className="conn"><div className="conn-ico"><Icon name={d.ico} size={13}/></div><span style={{ fontWeight: 500 }}>{d.type}</span></div></td>
                    <td className="mono" style={{ fontSize: 12, color: "var(--ink-dim)" }}>{d.name}</td>
                    <td><div style={{ display: "flex", alignItems: "center", gap: 8 }}><span className="mono" style={{ fontSize: 12 }}>{score === null ? '—' : `${score}%`}</span><div className={`bar ${barCls}`}><i style={{ width: `${score ?? 0}%` }}></i></div></div></td>
                    <td><span className={`sev ${SEV_CLASS[worst ?? 'Low']}`}><span className="dot" style={{ width: 5, height: 5, boxShadow: "none" }}></span>{worst ?? (score === null ? '—' : 'None')}</span></td>
                    <td className="mono" style={{ fontSize: 11.5, color: patchColor }}>{patchText}</td>
                    <td><button className="btn ghost" style={{ padding: "5px 8px" }} aria-label={`Open ${d.name}`}><Icon name="chevron" size={12}/></button></td>
                  </tr>
                )
              })}
              {rows.length === 0 && (
                <tr><td colSpan={6} className="mono" style={{ textAlign: 'center', color: 'var(--ink-mute)', fontSize: 11.5 }}>
                  {devices.length === 0 ? (status.lastError ?? 'Discovering devices on your network…') : `No devices match “${systemFilter}”.`}
                </td></tr>
              )}
            </tbody>
          </table>
        </div>

        <div className="card">
          <div className="card-head">
            <div>
              <div className="card-title">Network Activity</div>
              <div className="card-sub">live · {new Date(now).toTimeString().slice(0, 8)}</div>
            </div>
            <div className="tabbar">
              {WINDOWS.map((w) => <button key={w} className={win === w ? 'on' : ''} onClick={() => setWin(w)}>{w}</button>)}
            </div>
          </div>
          <NetActivity devices={here} events={threats.events} window={win} now={now} onSelect={nav.openDevice}/>
        </div>
      </div>
    </div>
  )
}
