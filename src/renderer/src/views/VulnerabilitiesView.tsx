import { useState } from 'react'
import { Icon } from '../components/Icon'
import { Sparkline } from '../components/charts'
import { useVanta, call } from '../context'
import { useNav } from '../nav'
import { shortAge, relTime, fmtDuration } from '../format'
import { SEV_CLASS, SEV_COLOR, SEVERITY_FILTERS, PROFILE_LABEL, type SeverityFilter } from './constants'
import { SEVERITIES, type ScanProfile, type Severity } from '@shared/types'

const ACCENT: Record<Severity, string> = { Critical: 'var(--red)', High: 'var(--amber)', Medium: 'var(--blue)', Low: 'var(--lime)' }

export function VulnerabilitiesView() {
  const { scan, settings, network, now, api } = useVanta()
  const nav = useNav()
  const [sev, setSev] = useState<SeverityFilter>('All')
  const [exploitedOnly, setExploitedOnly] = useState(false)
  const [profile, setProfile] = useState<ScanProfile>(settings.scanProfile)
  const findings = scan.findings
  const exploited = findings.filter((v) => v.exploited).length
  // Actively exploited CVEs first, then the existing risk order.
  const filtered = (sev === 'All' ? findings : findings.filter((v) => v.severity === sev))
    .filter((v) => !exploitedOnly || v.exploited)
    .map((v, i) => [v, i] as const)
    .sort(([a, ia], [b, ib]) => Number(!!b.exploited) - Number(!!a.exploited) || ia - ib)
    .map(([v]) => v)

  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, findings.filter((v) => v.severity === s).length])) as Record<Severity, number>
  const hist = scan.history
  const prev = hist.length >= 2 ? hist[hist.length - 2]!.counts : null

  const run = () => call(api?.scan.run({ profile }))
  const pct = scan.progress && scan.progress.total > 0 ? Math.round((scan.progress.done / scan.progress.total) * 100) : 0

  return (
    <div className="content fade-in">
      <div className="vuln-grid">
        {SEVERITIES.map((s) => {
          const delta = prev ? counts[s] - prev[s] : 0
          const up = delta > 0
          return (
            <div key={s} className="stat" style={s === 'Critical' ? { borderColor: 'oklch(0.50 0.22 28)' } : undefined}>
              <div className="num" style={s === 'Critical' ? { color: 'var(--red)' } : s === 'High' ? { color: 'var(--amber)' } : undefined}>{counts[s]}</div>
              <div className="lbl">{s}</div>
              <div className={`trend ${prev ? (up ? 'up' : delta < 0 ? 'down' : '') : ''}`}>
                {delta !== 0 && <Icon name={up ? 'arrow-up' : 'arrow-dn'} size={10}/>}
                {prev ? (delta === 0 ? 'No change vs last scan' : `${delta > 0 ? '+' : ''}${delta} vs last scan`) : 'First scan'}
              </div>
              <div className="micro"><Sparkline data={hist.map((h) => h.counts[s])} color={ACCENT[s]}/></div>
            </div>
          )
        })}
      </div>

      <div className="card">
        <div className="card-head">
          <div>
            <div className="card-title">Active Vulnerabilities</div>
            <div className="card-sub">
              {scan.nmapAvailable ? 'Service detection (nmap)' : 'Built-in service probes'} · sorted by risk · last scan {relTime(scan.lastScanAt, now)}{scan.lastDurationMs && !scan.scanning ? ` in ${fmtDuration(scan.lastDurationMs)}` : ''}
            </div>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', justifyContent: 'flex-end' }}>
            <select className="select" value={profile} onChange={(e) => setProfile(e.target.value as ScanProfile)} disabled={scan.scanning} aria-label="Scan profile">
              {(['quick', 'standard', 'extended'] as const).map((p) => <option key={p} value={p}>{PROFILE_LABEL[p]}</option>)}
            </select>
            {scan.scanning
              ? <button className="btn" onClick={() => call(api?.scan.cancel())}><Icon name="stop" size={12}/> Cancel</button>
              : <button className="btn primary" onClick={run} disabled={!network.cidr}>Run Scan</button>}
            <button className="btn ghost" onClick={() => call(api?.report.export('csv'))} disabled={findings.length === 0} title="Export findings as CSV"><Icon name="download" size={13}/></button>
            <div className="filter-bar">
              {exploited > 0 && (
                <button className={`chip ${exploitedOnly ? 'on' : ''}`} onClick={() => setExploitedOnly(!exploitedOnly)} title="CVEs in CISA's Known Exploited Vulnerabilities catalog">
                  Exploited<span className="mono" style={{ opacity: .7, marginLeft: 4 }}>{exploited}</span>
                </button>
              )}
              {SEVERITY_FILTERS.map((s) => (
                <button key={s} className={`chip ${sev === s ? 'on' : ''}`} onClick={() => setSev(s)}>
                  {s}{s !== 'All' && <span className="mono" style={{ opacity: .7, marginLeft: 4 }}>{counts[s]}</span>}
                </button>
              ))}
            </div>
          </div>
        </div>
        {scan.scanning && (
          <div style={{ marginBottom: 14 }}>
            <div className="card-sub">Scanning {scan.progress?.current ?? '…'} · {scan.progress?.done ?? 0}/{scan.progress?.total ?? 0} hosts · {PROFILE_LABEL[scan.profile ?? 'standard']} profile</div>
            <div className="progress"><i style={{ width: `${pct}%` }}></i></div>
          </div>
        )}
        {scan.lastError && !scan.scanning && <div className="banner" style={{ marginBottom: 14 }}><Icon name="threat" size={14}/>{scan.lastError}</div>}
        {filtered.length === 0 ? (
          <div className="empty">
            {scan.scanning
              ? 'Scanning your devices…'
              : scan.lastScanAt
                ? sev === 'All' ? 'No open findings. Nice.' : `No ${sev.toLowerCase()} findings.`
                : 'Run a scan to check every device for exposed services, weak TLS and known CVEs.'}
          </div>
        ) : (
          <table className="cve-table">
            <thead><tr>
              <th>ID</th><th>Title</th><th>Score</th><th>Severity</th><th>Affected</th><th>Patch</th><th>Age</th><th></th>
            </tr></thead>
            <tbody>
              {filtered.map((v) => {
                const c = SEV_COLOR[v.severity]
                return (
                  <tr key={v.key} onClick={() => nav.openFinding(v.key)}>
                    <td className="cve-id" style={{ color: 'var(--ink)' }}>{v.id}{v.exploited && <span className="sev crit" style={{ marginLeft: 6 }} title={`In CISA KEV since ${v.exploited.dateAdded}`}>KEV</span>}</td>
                    <td style={{ maxWidth: 360 }}>{v.title}{v.port ? <span className="mono" style={{ color: 'var(--ink-mute)', fontSize: 11 }}> · {v.port}/tcp</span> : null}</td>
                    <td>
                      <div className="scorewrap">
                        <span className="score" style={{ color: c }}>{v.score}</span>
                        <div className="scoremeter"><i style={{ width: `${v.score * 10}%`, background: c }}></i></div>
                      </div>
                    </td>
                    <td><span className={`sev ${SEV_CLASS[v.severity]}`}>{v.severity}</span></td>
                    <td className="mono" style={{ fontSize: 11.5, color: 'var(--ink-dim)' }}>{v.system}</td>
                    <td className="mono" style={{ fontSize: 11.5, color: v.patch === 'Available' ? 'var(--lime)' : v.patch === 'Renew' ? 'var(--amber)' : 'var(--ink-mute)' }}>{v.patch}</td>
                    <td className="mono" style={{ fontSize: 11.5, color: 'var(--ink-mute)' }}>{shortAge(v.firstSeen, now)}</td>
                    <td><Icon name="chevron" size={12}/></td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}
