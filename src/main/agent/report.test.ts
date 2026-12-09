import { describe, it, expect } from 'vitest'
import { buildReport, csvField, escapeHtml, reportFileName, type ReportData } from './report'
import { makeFinding } from './testing/fixtures'

const data = (): ReportData => ({
  generatedAt: Date.UTC(2026, 11, 9),
  appVersion: '1.0.0',
  network: { iface: 'en0', ip: '192.168.1.2', mac: null, netmask: null, cidr: '192.168.1.0/24', gatewayIp: '192.168.1.1', gatewayMac: null, dnsServers: [], dhcpServer: null, ssid: '<Home>', networkId: null, scopeSize: 253 },
  devices: [],
  scan: { scanning: false, progress: null, profile: null, lastScanAt: null, lastDurationMs: null, lastError: null, nmapAvailable: false, findings: [makeFinding('M', 'EXPOSURE-23', { title: '=HYPERLINK("x")', severity: 'High', evidence: 'a, "b"' })], hosts: [], history: [] },
  threats: { events: [], activeCount: 0, openCount: 0, acknowledgedCount: 0, lastUpdated: null }
})

describe('report', () => {
  it('escapes html and csv (including formula injection)', () => {
    expect(escapeHtml('<script>"&\'')).toBe('&lt;script&gt;&quot;&amp;&#39;')
    expect(csvField('=1+1')).toBe("'=1+1")
    expect(csvField('a,"b"')).toBe('"a,""b"""')
    expect(csvField(null)).toBe('')
  })
  it('builds all formats', () => {
    const html = buildReport('html', data())
    expect(html).toContain('&lt;Home&gt;')
    expect(html).not.toContain('<Home>')
    expect(html).toContain("default-src 'none'")
    const csv = buildReport('csv', data())
    expect(csv.split('\r\n')[0]).toMatch(/^severity,id,title/)
    expect(csv).toContain(`"'=HYPERLINK(""x"")"`)
    const json = JSON.parse(buildReport('json', data()))
    expect(json.format).toBe('vanta-report')
    expect(json.scan.findings).toHaveLength(1)
  })
  it('file names', () => {
    expect(reportFileName('csv', Date.UTC(2026, 11, 9, 8, 5))).toBe('vanta-report-2026-12-09-08-05.csv')
  })
})
