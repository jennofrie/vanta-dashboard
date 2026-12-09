import { describe, it, expect } from 'vitest'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import type { ReactNode } from 'react'
import { VantaProvider } from '../state'
import { NavContext, investigate, type Nav } from '../nav'
import { ExposureView } from './ExposureView'
import { VulnerabilitiesView } from './VulnerabilitiesView'
import { SettingsView } from './SettingsView'
import { FindingDrawer } from './Drawers'
import { installMockBridge, finding, event } from '../testing/mockBridge'
import { EMPTY_EDGE } from '../context'
import type { KevMatch } from '@shared/types'

const navCalls: string[] = []
const nav: Nav = {
  view: 'exposure', go: (v) => navCalls.push(`go:${v}`), openDevice: (m) => navCalls.push(`device:${m}`),
  openFinding: (k) => navCalls.push(`finding:${k}`), closeDrawer: () => navCalls.push('close')
}
const wrap = (ui: ReactNode) => render(<VantaProvider><NavContext.Provider value={nav}>{ui}</NavContext.Provider></VantaProvider>)

const KEV: KevMatch = { cve: 'CVE-2017-5521', name: 'NETGEAR Authentication Bypass', vendorProject: 'NETGEAR', product: 'R7000', dateAdded: '2022-03-25', dueDate: '2022-04-15', ransomware: true, requiredAction: 'Apply updates per vendor instructions.' }

describe('Exposure view', () => {
  it('shows the external address, risky mappings, advisories and tripwire hits', async () => {
    const { calls } = installMockBridge({
      edge: {
        ...EMPTY_EDGE, checkedAt: Date.now() - 60_000, gatewayIp: '192.168.1.1', upnp: 'available', externalIp: '81.2.69.142', externalIpSource: 'upnp', nat: 'public',
        router: { friendlyName: 'Home', manufacturer: 'NETGEAR', modelName: 'R7000', modelNumber: null },
        mappings: [{ protocol: 'TCP', externalPort: 3389, internalClient: '192.168.1.50', internalPort: 3389, description: 'rdp', enabled: true, leaseSec: 0, remoteHost: '', internalMac: 'PC', device: 'Office PC', risky: true }],
        advisories: [KEV]
      },
      canary: { enabled: true, boundIp: '192.168.1.23', listening: [1433, 2323], failed: [], hits: [{ ts: Date.now(), ip: '192.168.1.66', port: 2323, mac: 'CAM', device: 'Old camera' }] },
      intel: { kevCount: 1500, kevUpdatedAt: Date.now(), kevCatalogVersion: 'v1', updating: false, error: null }
    })
    wrap(<ExposureView/>)
    await waitFor(() => expect(screen.getByText('81.2.69.142')).toBeInTheDocument())
    expect(screen.getAllByText('Public address').length).toBeGreaterThan(0)
    expect(screen.getByText('Office PC')).toBeInTheDocument()
    expect(screen.getByText('Risky')).toBeInTheDocument()
    expect(screen.getByText(/NETGEAR Authentication Bypass/)).toBeInTheDocument()
    expect(screen.getByText(/used in ransomware campaigns/)).toBeInTheDocument()
    expect(screen.getByText('Old camera')).toBeInTheDocument()
    fireEvent.click(screen.getByText('Office PC'))
    expect(navCalls).toContain('device:PC')
    fireEvent.click(screen.getByText('Audit now'))
    await waitFor(() => expect(calls.some(([n]) => n === 'edge.audit')).toBe(true))
  })

  it('explains the empty, not-yet-audited state', async () => {
    installMockBridge({})
    wrap(<ExposureView/>)
    await waitFor(() => expect(screen.getByText(/Run an audit to see which ports/)).toBeInTheDocument())
    expect(screen.getByText(/Download the catalog/)).toBeInTheDocument()
  })

  it('routes exposure events to the Exposure view', () => {
    navCalls.length = 0
    investigate(event('u', { rule: 'UPNP_MAPPING', hostMac: 'PC' }), nav)
    investigate(event('c', { rule: 'CANARY_SCAN', hostMac: null }), nav)
    investigate(event('d', { rule: 'CANARY_TOUCH', hostMac: 'CAM' }), nav)
    expect(navCalls).toEqual(['go:exposure', 'go:exposure', 'device:CAM'])
  })
})

describe('KEV in vulnerabilities', () => {
  it('badges and filters actively exploited CVEs, and explains them in the drawer', async () => {
    const exploited = finding('NAS', 'CVE-2021-41773', { category: 'cve', title: 'Apache path traversal', exploited: { ...KEV, cve: 'CVE-2021-41773' } })
    const plain = finding('NAS', 'EXPOSURE-23', { title: 'Telnet service exposed' })
    installMockBridge({ findings: [plain, exploited] })
    wrap(<VulnerabilitiesView/>)
    await waitFor(() => expect(screen.getByText('KEV')).toBeInTheDocument())
    const rows = screen.getAllByRole('row')
    expect(rows[1]!.textContent).toContain('CVE-2021-41773') // exploited sorts first
    fireEvent.click(screen.getByText('Exploited'))
    await waitFor(() => expect(screen.queryByText('Telnet service exposed')).not.toBeInTheDocument())
  })

  it('finding drawer shows the KEV context', async () => {
    const f = finding('NAS', 'CVE-2021-41773', { category: 'cve', exploited: { ...KEV, cve: 'CVE-2021-41773' } })
    installMockBridge({ findings: [f] })
    wrap(<FindingDrawer findingKey={f.key}/>)
    await waitFor(() => expect(screen.getByText('Actively exploited')).toBeInTheDocument())
    expect(screen.getByText(/reports its use in ransomware campaigns/)).toBeInTheDocument()
  })
})

describe('Settings 1.1', () => {
  it('saves integration URLs on blur and sends a test', async () => {
    const { calls } = installMockBridge({})
    wrap(<SettingsView/>)
    const input = await screen.findByLabelText('Webhook URL')
    fireEvent.change(input, { target: { value: 'https://hooks.example/vanta' } })
    fireEvent.blur(input)
    await waitFor(() => expect(calls.some(([n, a]) => n === 'settings.update' && JSON.stringify(a).includes('hooks.example'))).toBe(true))
    expect(screen.getByText('Tripwires')).toBeInTheDocument()
    expect(screen.getByText('Known Exploited Vulnerabilities')).toBeInTheDocument()
    expect(screen.getByText('Run in background')).toBeInTheDocument()
  })
})
