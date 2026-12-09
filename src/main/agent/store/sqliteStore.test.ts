import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import { mkdtempSync, writeFileSync, existsSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { SqliteStore } from './sqliteStore'
import { convertLegacyState, importLegacyJson } from './legacyImport'
import { makeEvent, makeFinding, makeHost, makeHostScan } from '../testing/fixtures'

let store: SqliteStore
beforeEach(() => { store = new SqliteStore(':memory:') })
afterEach(() => store.close())

describe('SqliteStore hosts', () => {
  it('upserts, lists and deletes hosts', () => {
    store.upsertHosts([makeHost('AA:00:00:00:00:01', { ip: '192.168.1.2' }), makeHost('AA:00:00:00:00:02', { ip: '192.168.1.3' })])
    store.upsertHosts([makeHost('AA:00:00:00:00:01', { ip: '192.168.1.9', hostname: 'nas' })])
    expect(store.listHosts()).toHaveLength(2)
    expect(store.getHost('AA:00:00:00:00:01')?.hostname).toBe('nas')
    store.deleteHost('AA:00:00:00:00:01')
    expect(store.getHost('AA:00:00:00:00:01')).toBeNull()
  })
})

describe('SqliteStore presence', () => {
  it('tracks sessions and computes uptime shares', () => {
    const HOUR = 3_600_000
    const now = 100 * HOUR
    store.upsertHosts([makeHost('M1', { firstSeen: now - 48 * HOUR }), makeHost('M2', { firstSeen: now - 60_000 })])
    store.openSession('M1', now - 24 * HOUR)
    store.closeSession('M1', now - 12 * HOUR)
    store.openSession('M1', now - 6 * HOUR)
    store.openSession('M1', now - 5 * HOUR) // ignored: already open
    const shares = store.uptimeShares(now, 24 * HOUR)
    expect(shares.get('M1')).toBe(75) // 12h + 6h of 24h
    expect(shares.get('M2')).toBeNull() // observed < 10 min
    expect(store.listSessions('M1', now - 24 * HOUR)).toHaveLength(2)
  })
})

describe('SqliteStore events', () => {
  it('inserts, lists newest-first and transitions status once', () => {
    store.insertEvents([makeEvent('e1', { ts: 1 }), makeEvent('e2', { ts: 2 })])
    expect(store.listEvents(10).map((e) => e.id)).toEqual(['e2', 'e1'])
    expect(store.setEventStatus(['e1'], 'acknowledged', 5)).toBe(1)
    expect(store.setEventStatus(['e1'], 'resolved', 6)).toBe(1)
    expect(store.setEventStatus(['e1'], 'open', 7)).toBe(0) // resolved is terminal
    const e1 = store.listEvents(10).find((e) => e.id === 'e1')!
    expect(e1.status).toBe('resolved')
    expect(e1.resolvedAt).toBe(6)
    expect(store.listEventsByStatus(['open']).map((e) => e.id)).toEqual(['e2'])
  })
  it('finds latest by fingerprint and buckets per hour', () => {
    const HOUR = 3_600_000
    store.insertEvents([
      makeEvent('a', { fingerprint: 'F', ts: 10 * HOUR }),
      makeEvent('b', { fingerprint: 'F', ts: 11 * HOUR + 5 }),
      makeEvent('c', { fingerprint: 'G', ts: 11 * HOUR + 10 })
    ])
    expect(store.latestByFingerprint('F')?.id).toBe('b')
    expect(store.latestByFingerprint('nope')).toBeNull()
    expect(store.eventsPerHour(12 * HOUR, 3)).toEqual([0, 1, 2])
    expect(store.eventsPerHour(12 * HOUR, 3, (e) => e.id !== 'b')).toEqual([0, 1, 1])
  })
})

describe('SqliteStore findings', () => {
  it('preserves firstSeen while active and reports fresh keys', () => {
    const f = makeFinding('M', 'EXPOSURE-23', { port: 23, firstSeen: 100, lastSeen: 100 })
    expect(store.upsertFindings([f])).toEqual([f.key])
    expect(store.upsertFindings([{ ...f, firstSeen: 500, lastSeen: 500 }])).toEqual([])
    expect(store.listFindings()[0]!.firstSeen).toBe(100)
    store.resolveFindings([f.key], 600)
    expect(store.listFindings()).toHaveLength(0)
    // resurfacing is fresh again with a new firstSeen
    expect(store.upsertFindings([{ ...f, firstSeen: 900, lastSeen: 900 }])).toEqual([f.key])
    expect(store.listFindings()[0]!.firstSeen).toBe(900)
  })
})

describe('SqliteStore scans, samples, kv, prune, clear', () => {
  it('round-trips scans and history', () => {
    store.putHostScans([makeHostScan('M', { securityScore: 70 })])
    expect(store.listHostScans()[0]!.securityScore).toBe(70)
    store.addScanHistory({ ts: 1, counts: { Critical: 1, High: 0, Medium: 0, Low: 0 } }, 1000)
    store.addScanHistory({ ts: 2, counts: { Critical: 0, High: 0, Medium: 0, Low: 0 } }, 1000)
    expect(store.listScanHistory(10).map((p) => p.ts)).toEqual([1, 2])
  })
  it('keeps samples ordered oldest→newest', () => {
    store.addSample(1, 5, 6)
    store.addSample(2, 7, 8)
    expect(store.listSamples(10)).toEqual([5, 7])
  })
  it('stores JSON kv', () => {
    store.setKv('dns', ['192.168.1.1'])
    expect(store.getKv<string[]>('dns')).toEqual(['192.168.1.1'])
    expect(store.getKv('missing')).toBeNull()
  })
  it('prunes resolved history but keeps open and acknowledged (still live) events', () => {
    store.insertEvents([makeEvent('old-open', { ts: 1 }), makeEvent('old-acked', { ts: 1, status: 'acknowledged' }), makeEvent('old-done', { ts: 1, status: 'resolved' })])
    store.prune(10)
    expect(store.listEvents(10).map((e) => e.id).sort()).toEqual(['old-acked', 'old-open'])
  })
  it('clearData wipes everything except settings', () => {
    store.setKv('settings', { a: 1 })
    store.setKv('gatewayIp', '1.2.3.4')
    store.upsertHosts([makeHost('M')])
    store.clearData()
    expect(store.listHosts()).toHaveLength(0)
    expect(store.getKv('settings')).toEqual({ a: 1 })
    expect(store.getKv('gatewayIp')).toBeNull()
  })
})

describe('legacy JSON import', () => {
  it('converts old hosts and events', () => {
    const { hosts, events } = convertLegacyState({
      hosts: {
        'aa:bb:cc:dd:ee:ff': { ip: '10.0.0.5', mac: 'aa:bb:cc:dd:ee:ff', hostname: 'tv', deviceClass: 'laptop' },
        bad: { ip: '10.0.0.6', mac: 'zz' }
      },
      events: [{ sev: 'Medium', title: 'New device joined the network', source: '10.0.0.5' }, { sev: 'Bogus', title: 'Gateway IP changed' }],
      gatewayIp: '10.0.0.1'
    }, 5000)
    expect(hosts).toHaveLength(1)
    expect(hosts[0]!.mac).toBe('AA:BB:CC:DD:EE:FF')
    expect(hosts[0]!.deviceClass).toBe('computer')
    expect(events.map((e) => e.rule)).toEqual(['NEW_DEVICE', 'GATEWAY_CHANGE'])
    expect(events[1]!.sev).toBe('Low')
    expect(events.every((e) => e.status === 'acknowledged')).toBe(true)
  })
  it('imports a file once and renames it', () => {
    const dir = mkdtempSync(join(tmpdir(), 'vanta-'))
    const path = join(dir, 'vanta-state.json')
    writeFileSync(path, JSON.stringify({ hosts: { x: { ip: '10.0.0.2', mac: '00:11:22:33:44:55' } }, events: [] }))
    expect(importLegacyJson(path, store)).toBe(true)
    expect(existsSync(path)).toBe(false)
    expect(existsSync(`${path}.migrated`)).toBe(true)
    expect(store.listHosts()).toHaveLength(1)
    expect(importLegacyJson(path, store)).toBe(false)
    rmSync(dir, { recursive: true, force: true })
  })
})
