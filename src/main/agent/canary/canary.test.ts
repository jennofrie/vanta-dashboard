import { describe, it, expect } from 'vitest'
import net from 'node:net'
import { evaluateCanaryHit, pushHit, MAX_HITS } from './tripwire'
import { listenCanary } from './listener'
import { makeHost } from '../testing/fixtures'

const host = makeHost('AA:00:00:00:00:66', { ip: '192.168.1.66', customName: 'Old camera', vendor: 'Hikvision', networkId: 'NET' })

describe('tripwire rules', () => {
  it('raises a touch, then a scan on three ports within a minute', () => {
    const t0 = 1_000_000
    const first = evaluateCanaryHit({ ts: t0, ip: '192.168.1.66', port: 2323, mac: host.mac, device: 'Old camera' }, [], 'NET', host)
    expect(first.map((c) => `${c.rule}:${c.sev}`)).toEqual(['CANARY_TOUCH:High'])
    expect(first[0]!.desc).toContain('Hikvision')
    const recent = [
      { ts: t0 + 1000, ip: '192.168.1.66', port: 3389, mac: host.mac, device: null },
      { ts: t0, ip: '192.168.1.66', port: 2323, mac: host.mac, device: null }
    ]
    const third = evaluateCanaryHit({ ts: t0 + 2000, ip: '192.168.1.66', port: 1433, mac: host.mac, device: null }, recent, 'NET', host)
    expect(third.map((c) => c.rule)).toEqual(['CANARY_TOUCH', 'CANARY_SCAN'])
    expect(third[1]!.desc).toContain('1433, 2323, 3389')
    const late = evaluateCanaryHit({ ts: t0 + 120_000, ip: '192.168.1.66', port: 1433, mac: host.mac, device: null }, recent, 'NET', host)
    expect(late.map((c) => c.rule)).toEqual(['CANARY_TOUCH'])
  })

  it('keys unknown sources by IP and caps history', () => {
    const c = evaluateCanaryHit({ ts: 1, ip: '192.168.1.99', port: 9200, mac: null, device: null }, [], 'NET', null)
    expect(c[0]!.fingerprint).toBe('CANARY_TOUCH|NET|192.168.1.99')
    let hits: Parameters<typeof pushHit>[0] = []
    for (let i = 0; i < MAX_HITS + 5; i++) hits = pushHit(hits, { ts: i, ip: 'x', port: 1, mac: null, device: null })
    expect(hits).toHaveLength(MAX_HITS)
    expect(hits[0]!.ts).toBe(MAX_HITS + 4)
  })
})

describe('listener', () => {
  it('reports a connection, skips busy ports and closes cleanly', async () => {
    const busy = net.createServer()
    await new Promise<void>((r) => busy.listen(0, '127.0.0.1', () => r()))
    const busyPort = (busy.address() as net.AddressInfo).port
    const free = await new Promise<number>((r) => {
      const s = net.createServer().listen(0, '127.0.0.1', () => {
        const p = (s.address() as net.AddressInfo).port
        s.close(() => r(p))
      })
    })
    const hits: Array<[string, number]> = []
    const handle = await listenCanary('127.0.0.1', [free, busyPort], (ip, port) => hits.push([ip, port]))
    expect(handle.listening).toEqual([free])
    expect(handle.failed).toEqual([{ port: busyPort, reason: 'port already in use' }])
    await new Promise<void>((resolve) => {
      const c = net.connect(free, '127.0.0.1')
      c.on('close', () => resolve())
      c.on('error', () => resolve())
    })
    await new Promise((r) => setTimeout(r, 20))
    expect(hits).toEqual([['127.0.0.1', free]])
    await handle.close()
    busy.close()
  })
})
