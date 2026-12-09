import { describe, it, expect } from 'vitest'
import { render, screen } from '@testing-library/react'
import { HealthGauge, ThreatForecast, Sparkline, NetActivity } from './charts'
import { buildForecast } from '../forecast'
import { device, event } from '../testing/mockBridge'

describe('charts', () => {
  it('Sparkline draws a polyline, even for 0 or 1 points', () => {
    for (const data of [[1, 4, 2, 8, 5], [3], []]) {
      const { container } = render(<Sparkline data={data} />)
      const pts = container.querySelector('polyline')?.getAttribute('points') ?? ''
      expect(pts).not.toMatch(/NaN|Infinity/)
    }
  })

  it('HealthGauge renders the honest label', () => {
    render(<HealthGauge value={76} />)
    expect(screen.getByText('security health score')).toBeInTheDocument()
  })

  it('ThreatForecast scales to the data and renders both series', () => {
    const now = Date.now()
    const evs = Array.from({ length: 120 }, (_, i) => event(String(i), { ts: now - (i % 3) * 86_400_000 }))
    const { container } = render(<ThreatForecast data={buildForecast(evs, now)} />)
    expect(container.querySelectorAll('path').length).toBeGreaterThanOrEqual(3)
    const labels = [...container.querySelectorAll('text')].map((t) => t.textContent)
    expect(labels).toEqual(expect.arrayContaining(['0', '20', '40'])) // 40/day → nice max 40, integer midpoint
  })

  it('NetActivity plots real devices and counts live events', () => {
    const { container } = render(<NetActivity now={Date.now()} devices={[device('A'), device('B', { online: false })]} events={[event('1', { hostMac: 'A', sev: 'High' })]} />)
    expect(container.querySelectorAll('.node')).toHaveLength(1)
    expect(container.querySelector('.node.red')).not.toBeNull()
    expect(screen.getByText('1 active')).toBeInTheDocument()
  })
})
