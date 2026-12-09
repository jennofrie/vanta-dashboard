import { describe, it, expect, afterAll } from 'vitest'
import net from 'node:net'
import { parsePingRtt, pingArgs, reachabilityScore, tcpKnock, tcpPing } from './liveness'

describe('parsePingRtt', () => {
  it('parses Linux, macOS and Windows outputs', () => {
    expect(parsePingRtt('64 bytes from 192.168.1.1: icmp_seq=1 ttl=64 time=1.84 ms')).toBe(1.84)
    expect(parsePingRtt('64 bytes from 192.168.1.1: icmp_seq=0 ttl=64 time=3.215 ms')).toBe(3.215)
    expect(parsePingRtt('Reply from 192.168.1.1: bytes=32 time<1ms TTL=64')).toBe(1)
    expect(parsePingRtt('Reply from 192.168.1.1: bytes=32 time=12ms TTL=64')).toBe(12)
    expect(parsePingRtt('Antwort von 192.168.1.1: Bytes=32 Zeit=4ms TTL=64')).toBe(4)
    expect(parsePingRtt('Request timed out.')).toBeNull()
  })
  it('builds platform flags', () => {
    expect(pingArgs('1.2.3.4', 'win32')).toEqual(['-n', '1', '-w', '1000', '1.2.3.4'])
    expect(pingArgs('1.2.3.4', 'darwin')[2]).toBe('-t')
    expect(pingArgs('1.2.3.4', 'linux')[2]).toBe('-W')
  })
})

describe('reachabilityScore', () => {
  it('is monotonic in latency and 0 when offline', () => {
    expect(reachabilityScore(false, 1)).toBe(0)
    expect(reachabilityScore(true, 2)).toBe(100)
    const a = reachabilityScore(true, 20)
    const b = reachabilityScore(true, 200)
    expect(a).toBeGreaterThan(b)
    expect(reachabilityScore(true, 10_000)).toBe(10)
    expect(reachabilityScore(true, null)).toBe(60)
  })
})

describe('tcp liveness (loopback)', () => {
  const server = net.createServer((s) => s.destroy())
  let openPort = 0
  let closedPort = 0
  const ready = new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      openPort = (server.address() as net.AddressInfo).port
      const tmp = net.createServer()
      tmp.listen(0, '127.0.0.1', () => {
        closedPort = (tmp.address() as net.AddressInfo).port
        tmp.close(() => resolve())
      })
    })
  })
  afterAll(() => server.close())

  it('treats accept and refusal as alive', async () => {
    await ready
    expect((await tcpKnock('127.0.0.1', openPort, 500)).alive).toBe(true)
    const refused = await tcpKnock('127.0.0.1', closedPort, 500)
    expect(refused.alive).toBe(true)
    expect(refused.rttMs).not.toBeNull()
    expect((await tcpPing('127.0.0.1', 500, [closedPort])).alive).toBe(true)
  })
})
