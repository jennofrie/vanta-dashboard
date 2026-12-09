import { describe, it, expect } from 'vitest'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import type { ReactNode } from 'react'
import { VantaProvider } from '../state'
import { NavContext, type Nav } from '../nav'
import { DashboardView } from './DashboardView'
import { NetworkView } from './NetworkView'
import { VulnerabilitiesView } from './VulnerabilitiesView'
import { DevicesView } from './DevicesView'
import { ThreatsView } from './ThreatsView'
import { AlertsView } from './AlertsView'
import { SettingsView } from './SettingsView'
import { HelpView } from './HelpView'
import { DeviceDrawer, FindingDrawer } from './Drawers'
import { installMockBridge, device, finding, event } from '../testing/mockBridge'

const navCalls: string[] = []
const nav: Nav = {
  view: 'dashboard',
  go: (v) => navCalls.push(`go:${v}`),
  openDevice: (m) => navCalls.push(`device:${m}`),
  openFinding: (k) => navCalls.push(`finding:${k}`),
  closeDrawer: () => navCalls.push('close')
}
const wrap = (ui: ReactNode) => render(<VantaProvider><NavContext.Provider value={nav}>{ui}</NavContext.Provider></VantaProvider>)

const DEVICES = [
  device('GW', { name: 'Router', isGateway: true, ip: '192.168.1.1', ico: 'router', type: 'Router' }),
  device('NAS', { name: 'Office NAS', ip: '192.168.1.40', securityScore: 60, worstSeverity: 'High', openFindings: 2, trusted: false })
]
const FINDINGS = [finding('NAS', 'EXPOSURE-23', { port: 23, title: 'Telnet service exposed', system: 'Office NAS' })]
const EVENTS = [event('e1', { title: 'New device joined the network', hostMac: 'NAS' }), event('e2', { title: 'DNS resolver changed', status: 'acknowledged', sev: 'High' })]

describe('views (live data via the bridge)', () => {
  it('Dashboard shows real devices, findings and network facts', async () => {
    installMockBridge({ devices: DEVICES, findings: FINDINGS, events: EVENTS })
    wrap(<DashboardView />)
    expect(screen.getByText('System Health')).toBeInTheDocument()
    await waitFor(() => expect(screen.getByText('Office NAS')).toBeInTheDocument())
    expect(screen.getByText('192.168.1.0/24')).toBeInTheDocument()
    expect(screen.getByText('60%')).toBeInTheDocument()
    expect(screen.queryByText(/Toma|vanta\.io|SIEM/)).toBeNull()
  })

  it('Dashboard Run Scan calls the agent', async () => {
    const { calls } = installMockBridge({ devices: DEVICES })
    wrap(<DashboardView />)
    await waitFor(() => expect(screen.getByText('Office NAS')).toBeInTheDocument())
    fireEvent.click(screen.getByRole('button', { name: /Run Scan/ }))
    expect(calls.some(([n]) => n === 'scan.run')).toBe(true)
  })

  it('Network renders topology with the gateway', async () => {
    installMockBridge({ devices: DEVICES })
    wrap(<NetworkView />)
    expect(screen.getByText('Network Topology')).toBeInTheDocument()
    await waitFor(() => expect(screen.getAllByText('Router').length).toBeGreaterThan(0))
    fireEvent.click(screen.getByText('Heatmap'))
    expect(screen.getByText(/colour = risk/)).toBeInTheDocument()
  })

  it('Vulnerabilities lists findings and opens the drawer', async () => {
    installMockBridge({ findings: FINDINGS })
    wrap(<VulnerabilitiesView />)
    await waitFor(() => expect(screen.getByText('Telnet service exposed')).toBeInTheDocument())
    fireEvent.click(screen.getByText('Telnet service exposed'))
    expect(navCalls).toContain(`finding:${FINDINGS[0]!.key}`)
  })

  it('Devices offers Trust for untrusted devices', async () => {
    const { calls } = installMockBridge({ devices: DEVICES })
    wrap(<DevicesView />)
    await waitFor(() => expect(screen.getByText('Office NAS')).toBeInTheDocument())
    fireEvent.click(screen.getByText('Trust'))
    expect(calls).toContainEqual(['devices.update', ['NAS', { trusted: true }]])
    expect(screen.getByText('Untrusted')).toBeInTheDocument()
  })

  it('Threats shows the feed with relative times', async () => {
    installMockBridge({ events: EVENTS })
    wrap(<ThreatsView />)
    await waitFor(() => expect(screen.getByText('DNS resolver changed')).toBeInTheDocument())
    expect(screen.getAllByText('1 min ago').length).toBeGreaterThan(0)
  })

  it('Alerts acknowledges open events', async () => {
    const { calls } = installMockBridge({ events: EVENTS })
    wrap(<AlertsView />)
    await waitFor(() => expect(screen.getByText('1 open · 1 acknowledged')).toBeInTheDocument())
    fireEvent.click(screen.getByText('Ack'))
    expect(calls).toContainEqual(['threats.acknowledge', [['e1']]])
  })

  it('Settings updates through the bridge', async () => {
    const { calls } = installMockBridge()
    wrap(<SettingsView />)
    fireEvent.click(screen.getByRole('switch', { name: 'mDNS' }))
    expect(calls).toContainEqual(['settings.update', [{ discovery: { mdns: false } }]])
  })

  it('Help renders', () => {
    installMockBridge()
    wrap(<HelpView />)
    expect(screen.getByText('What VANTA does')).toBeInTheDocument()
  })

  it('Drawers render details and handle missing items', async () => {
    installMockBridge({ devices: DEVICES, findings: FINDINGS })
    wrap(<><DeviceDrawer mac="NAS" /></>)
    await waitFor(() => expect(screen.getByText('Identity')).toBeInTheDocument())
    installMockBridge({ findings: [] })
    wrap(<FindingDrawer findingKey="nope" />)
    expect(screen.getByText('Finding resolved')).toBeInTheDocument()
  })
})
