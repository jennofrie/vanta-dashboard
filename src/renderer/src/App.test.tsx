import { describe, it, expect } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import App from './App'
import { installMockBridge, device, finding, event } from './testing/mockBridge'

describe('App', () => {
  it('renders the brand, dashboard and real identity', async () => {
    installMockBridge()
    render(<App />)
    expect(screen.getByText('VANTA')).toBeInTheDocument()
    expect(screen.getByText('System Health')).toBeInTheDocument()
    await waitFor(() => expect(screen.getByText('alex')).toBeInTheDocument())
  })

  it('switches views from the sidebar', () => {
    installMockBridge()
    render(<App />)
    fireEvent.click(screen.getByText('Network', { selector: '.nav-item span' }))
    expect(screen.getByText('Network Topology')).toBeInTheDocument()
    fireEvent.click(screen.getByText('Settings', { selector: '.nav-item' }))
    expect(screen.getByText('Sweep interval')).toBeInTheDocument()
  })

  it('shows real badge counts', async () => {
    installMockBridge({ events: [event('a', { sev: 'High' }), event('b', { sev: 'Medium' })] })
    const { container } = render(<App />)
    await waitFor(() => expect(container.querySelector('.nav-badge.red')?.textContent).toBe('1'))
  })

  it('search finds a device and opens its drawer', async () => {
    installMockBridge({
      devices: [device('AA', { name: 'Living Room TV', ip: '192.168.1.50' })],
      findings: [finding('AA', 'CVE-2024-6387', { title: 'regreSSHion' })]
    })
    render(<App />)
    await waitFor(() => expect(screen.getAllByText('Living Room TV').length).toBeGreaterThan(0))
    const input = screen.getByLabelText('Search devices, findings and alerts')
    fireEvent.focus(input)
    fireEvent.change(input, { target: { value: 'living' } })
    fireEvent.keyDown(input, { key: 'Enter' })
    await waitFor(() => expect(screen.getByText('Identity')).toBeInTheDocument())
  })

  it('Quick Scan triggers a quick profile scan', async () => {
    const { calls } = installMockBridge()
    render(<App />)
    const btn = await screen.findByRole('button', { name: /Quick Scan/ })
    await waitFor(() => expect(btn).not.toBeDisabled())
    fireEvent.click(btn)
    expect(calls).toContainEqual(['scan.run', [{ profile: 'quick' }]])
  })
})
