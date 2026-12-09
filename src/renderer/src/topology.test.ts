import { describe, it, expect } from 'vitest'
import type { Device } from '@shared/types'
import { buildTopology, nodeRisk, nodeState, pathEdges, WAN_ID, MAX_TOPOLOGY_HOSTS } from './topology'

function dev(mac: string, over: Partial<Device> = {}): Device {
  return {
    name: mac, type: 'Device', ico: 'device', mac, ip: '192.168.1.10', online: true, signal: 90, role: 'Endpoint',
    deviceClass: 'computer', hostname: null, customName: null, privateMac: false, model: null, os: null, classConfidence: 0.5,
    classEvidence: [], services: [], latencyMs: 3, firstSeen: 0, lastSeen: 0, trusted: true, notes: '', isGateway: false,
    isSelf: false, uptime24h: null, securityScore: null, worstSeverity: null, openFindings: 0, ...over
  }
}

describe('buildTopology', () => {
  it('is empty for no devices', () => {
    expect(buildTopology([])).toEqual({ nodes: [], edges: [], hidden: 0 })
  })
  it('centres the gateway with a WAN node and links every host to it', () => {
    const g = buildTopology([
      dev('GW', { isGateway: true, ip: '192.168.1.1', ico: 'router' }),
      dev('SELF', { isSelf: true, ip: '192.168.1.23' }),
      dev('CAM', { ip: '192.168.1.40', worstSeverity: 'High', securityScore: 80 })
    ])
    const gw = g.nodes.find((n) => n.id === 'GW')!
    expect(gw).toMatchObject({ x: 50, kind: 'gateway' })
    expect(g.nodes.find((n) => n.id === WAN_ID)).toMatchObject({ kind: 'wan', ico: 'globe' })
    expect(g.nodes.find((n) => n.id === 'SELF')).toMatchObject({ ico: 'shield', kind: 'self' })
    expect(g.nodes.find((n) => n.id === 'CAM')).toMatchObject({ state: 'red', risk: 20 })
    expect(g.edges).toEqual(expect.arrayContaining([['GW', WAN_ID], ['SELF', 'GW'], ['CAM', 'GW']]))
    for (const n of g.nodes) {
      expect(n.x).toBeGreaterThanOrEqual(0)
      expect(n.x).toBeLessThanOrEqual(100)
      expect(n.y).toBeGreaterThanOrEqual(0)
      expect(n.y).toBeLessThanOrEqual(100)
    }
  })
  it('caps the number of drawn hosts and reports the rest', () => {
    const many = Array.from({ length: 60 }, (_, i) => dev(`M${i}`, { ip: `192.168.1.${i + 2}` }))
    const g = buildTopology([dev('GW', { isGateway: true, ip: '192.168.1.1' }), ...many])
    expect(g.nodes.filter((n) => n.kind === 'host')).toHaveLength(MAX_TOPOLOGY_HOSTS)
    expect(g.hidden).toBe(20)
    // no two nodes on top of each other
    const keys = new Set(g.nodes.map((n) => `${n.x},${n.y}`))
    expect(keys.size).toBe(g.nodes.length)
  })
  it('falls back to self as the hub when the gateway is unknown', () => {
    const g = buildTopology([dev('SELF', { isSelf: true }), dev('A')])
    expect(g.nodes[0]).toMatchObject({ id: 'SELF', kind: 'self' })
    expect(g.nodes.some((n) => n.kind === 'wan')).toBe(false)
  })
  it('path edges walk up to the WAN', () => {
    const g = buildTopology([dev('GW', { isGateway: true }), dev('A')])
    expect([...pathEdges(g, 'A')]).toEqual(['A>GW', `GW>${WAN_ID}`])
    expect(pathEdges(g, null).size).toBe(0)
  })
  it('risk and state helpers', () => {
    expect(nodeState({ worstSeverity: 'Medium' })).toBe('warn')
    expect(nodeState({ worstSeverity: null })).toBe('ok')
    expect(nodeRisk({ securityScore: null, trusted: false, isSelf: false })).toBe(15)
    expect(nodeRisk({ securityScore: 40, trusted: true, isSelf: false })).toBe(60)
  })
})
