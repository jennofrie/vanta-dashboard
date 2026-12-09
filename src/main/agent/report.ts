// Offline report generation (pure). The IPC layer asks the user where to save.
import type { Device, NetworkInfo, ReportFormat, ScanResult, ThreatsState } from '@shared/types'
import { SEVERITIES } from '@shared/types'

export interface ReportData {
  generatedAt: number
  appVersion: string
  network: NetworkInfo
  devices: Device[]
  scan: ScanResult
  threats: ThreatsState
}

export function escapeHtml(s: unknown): string {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!)
}

/** RFC 4180 field; also neutralises spreadsheet formula injection (=,+,-,@ prefixes). */
export function csvField(v: unknown): string {
  let s = v === null || v === undefined ? '' : String(v)
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s
}

const iso = (t: number | null | undefined) => (t ? new Date(t).toISOString() : '')

export function buildCsv(d: ReportData): string {
  const head = ['severity', 'id', 'title', 'score', 'host', 'ip', 'port', 'category', 'evidence', 'remediation', 'first_seen', 'last_seen']
  const rows = d.scan.findings.map((f) => [f.severity, f.id, f.title, f.score, f.system, f.ip, f.port ?? '', f.category, f.evidence, f.remediation, iso(f.firstSeen), iso(f.lastSeen)])
  return [head, ...rows].map((r) => r.map(csvField).join(',')).join('\r\n') + '\r\n'
}

export function buildJson(d: ReportData): string {
  return JSON.stringify({ format: 'vanta-report', version: 1, ...d }, null, 2)
}

export function buildHtml(d: ReportData): string {
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, d.scan.findings.filter((f) => f.severity === s).length]))
  const n = d.network
  const sevColor: Record<string, string> = { Critical: '#e5484d', High: '#f0883e', Medium: '#e2b93b', Low: '#58a6ff' }
  const findings = d.scan.findings.map((f) => `<tr><td><span class="sev" style="background:${sevColor[f.severity]}">${escapeHtml(f.severity)}</span></td><td>${escapeHtml(f.id)}</td><td>${escapeHtml(f.title)}<div class="muted">${escapeHtml(f.evidence)}</div></td><td>${escapeHtml(f.system)}<div class="muted">${escapeHtml(f.ip)}${f.port ? `:${f.port}` : ''}</div></td><td>${escapeHtml(f.score)}</td><td>${escapeHtml(f.remediation)}</td></tr>`).join('')
  const devices = d.devices.map((x) => `<tr><td>${escapeHtml(x.name)}</td><td>${escapeHtml(x.type)}</td><td>${escapeHtml(x.ip)}</td><td>${escapeHtml(x.mac)}</td><td>${escapeHtml(x.vendor ?? '')}</td><td>${x.online ? 'Online' : 'Offline'}</td><td>${x.trusted ? 'Yes' : 'No'}</td><td>${x.securityScore ?? '—'}</td></tr>`).join('')
  const events = d.threats.events.slice(0, 100).map((e) => `<tr><td>${escapeHtml(iso(e.ts))}</td><td>${escapeHtml(e.sev)}</td><td>${escapeHtml(e.title)}<div class="muted">${escapeHtml(e.desc)}</div></td><td>${escapeHtml(e.source)}</td><td>${escapeHtml(e.status)}</td></tr>`).join('')
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>VANTA network report</title><style>
body{font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;background:#0c1320;color:#e6edf3;margin:0;padding:32px}
h1{margin:0 0 4px;font-size:22px}h2{margin:32px 0 8px;font-size:16px}.muted{color:#8b98a9;font-size:12px}
table{width:100%;border-collapse:collapse;margin-top:8px}th,td{text-align:left;padding:8px;border-bottom:1px solid #1f2a3a;vertical-align:top}
th{color:#8b98a9;font-weight:500;font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.kpis{display:flex;gap:12px;flex-wrap:wrap;margin-top:16px}.kpi{background:#121b2b;border:1px solid #1f2a3a;border-radius:10px;padding:12px 16px;min-width:120px}
.kpi b{display:block;font-size:22px}.sev{color:#0c1320;border-radius:6px;padding:2px 8px;font-size:12px;font-weight:600}
@media print{body{background:#fff;color:#000}.kpi{background:#fff}}
</style></head><body>
<h1>VANTA network security report</h1>
<div class="muted">Generated ${escapeHtml(iso(d.generatedAt))} · VANTA ${escapeHtml(d.appVersion)} · ${escapeHtml(n.ssid ?? n.iface ?? '')} ${escapeHtml(n.cidr ?? '')} · gateway ${escapeHtml(n.gatewayIp ?? '—')}</div>
<div class="kpis"><div class="kpi"><b>${d.devices.length}</b><span class="muted">devices</span></div>
${SEVERITIES.map((s) => `<div class="kpi"><b style="color:${sevColor[s]}">${counts[s]}</b><span class="muted">${s}</span></div>`).join('')}
<div class="kpi"><b>${d.threats.openCount}</b><span class="muted">open alerts</span></div></div>
<h2>Findings</h2>${findings ? `<table><thead><tr><th>Severity</th><th>ID</th><th>Issue</th><th>Host</th><th>Score</th><th>Remediation</th></tr></thead><tbody>${findings}</tbody></table>` : '<p class="muted">No open findings. Last scan: ' + escapeHtml(iso(d.scan.lastScanAt) || 'never') + '</p>'}
<h2>Devices</h2><table><thead><tr><th>Name</th><th>Type</th><th>IP</th><th>MAC</th><th>Vendor</th><th>Status</th><th>Trusted</th><th>Score</th></tr></thead><tbody>${devices}</tbody></table>
<h2>Recent events</h2><table><thead><tr><th>Time (UTC)</th><th>Severity</th><th>Event</th><th>Source</th><th>Status</th></tr></thead><tbody>${events}</tbody></table>
<p class="muted">Version-based CVE detection cannot see vendor backports; verify each CVE against your vendor's advisory. This report was produced entirely on this computer.</p>
</body></html>`
}

export function buildReport(format: ReportFormat, d: ReportData): string {
  if (format === 'csv') return buildCsv(d)
  if (format === 'json') return buildJson(d)
  return buildHtml(d)
}

export function reportFileName(format: ReportFormat, now: number): string {
  const stamp = new Date(now).toISOString().slice(0, 16).replace(/[:T]/g, '-')
  return `vanta-report-${stamp}.${format}`
}
