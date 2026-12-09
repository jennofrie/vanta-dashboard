import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import net from 'node:net'
import type { OpenPort } from '@shared/types'
import { SqliteStore } from '../store/sqliteStore'
import { buildFindings, hostSecurityScore, worstSeverity } from './findings'
import { Scanner, mergePort, scanHost, type ScannerDeps, type ScanOptions } from './scanner'
import { exchange, scanPorts, tcpConnect } from './connect'
import { probeService } from './probes'
import { makePort } from '../testing/fixtures'

const T = { mac: 'AA:00:00:00:00:01', ip: '192.168.1.10', system: 'nas' }

describe('buildFindings', () => {
  it('maps exposures, confirmed misconfigs (superseding exposures), CVEs and TLS issues', () => {
    const now = Date.UTC(2026, 11, 9)
    const ports: OpenPort[] = [
      makePort(23, { service: 'telnet' }),
      makePort(6379, { product: 'Redis' }),
      makePort(22, { product: 'OpenSSH', version: '8.9p1' }),
      makePort(443, {
        product: 'nginx', version: '1.24.0',
        tls: { subject: 'router', issuer: 'router', validFrom: 0, validTo: now - 1, selfSigned: true, protocol: 'TLSv1.2', legacyAccepted: true }
      }),
      makePort(80, { product: 'Apache httpd', version: '2.4.49' })
    ]
    const flags = new Map([
      [6379, { redis: 'open' as const }],
      [80, { components: [{ product: 'Apache httpd', version: '2.4.49' }, { product: 'PHP', version: '7.4.3' }] }]
    ])
    const fs = buildFindings(T, ports, flags, now)
    const ids = fs.map((f) => `${f.id}@${f.port}`)
    expect(ids).toContain('EXPOSURE-23@23')
    expect(ids).toContain('VANTA-REDIS-NOAUTH@6379')
    expect(ids).not.toContain('EXPOSURE-6379@6379')
    expect(ids).toContain('CVE-2024-6387@22')
    expect(ids).toContain('VANTA-TLS-EXPIRED@443')
    expect(ids).toContain('VANTA-TLS-SELFSIGNED@443')
    expect(ids).toContain('VANTA-TLS-LEGACY@443')
    expect(ids).toContain('VANTA-PHP-EOL@80')
    // the same CVE reported by product and component is deduped
    expect(ids.filter((i) => i === 'CVE-2021-42013@80')).toHaveLength(1)
    expect(new Set(fs.map((f) => f.key)).size).toBe(fs.length)
    expect(fs[0]!.severity).toBe('Critical') // sorted worst first
    expect(fs.every((f) => f.key === `${T.mac}|${f.id}|${f.port}`)).toBe(true)
    expect(fs.find((f) => f.id === 'CVE-2024-6387')!.description).toMatch(/backport/)
  })

  it('scores hosts', () => {
    expect(hostSecurityScore([])).toBe(100)
    expect(hostSecurityScore([{ severity: 'High' }, { severity: 'Low' }])).toBe(78)
    expect(hostSecurityScore(Array(5).fill({ severity: 'Critical' }))).toBe(0)
    expect(worstSeverity([{ severity: 'Low' }, { severity: 'High' }])).toBe('High')
    expect(worstSeverity([])).toBeNull()
  })
})

describe('mergePort', () => {
  it('prefers nmap product/version but keeps probe banner and tls', () => {
    const probe = makePort(22, { service: 'ssh', product: 'OpenSSH', version: null, banner: 'SSH-2.0-OpenSSH_8.9p1' })
    const nm = makePort(22, { service: 'ssh', product: 'OpenSSH', version: '8.9p1', banner: 'OpenSSH 8.9p1', cpe: ['cpe:/a:openbsd:openssh:8.9p1'] })
    expect(mergePort(probe, nm)).toMatchObject({ version: '8.9p1', banner: 'SSH-2.0-OpenSSH_8.9p1', cpe: ['cpe:/a:openbsd:openssh:8.9p1'] })
    expect(mergePort(probe, undefined)).toBe(probe)
  })
})

function fakeDeps(open: Record<string, number[]>, over: Partial<ScannerDeps> = {}): ScannerDeps {
  let t = 1_000_000
  return {
    now: () => (t += 10),
    scanPorts: async (ip) => open[ip] ?? [],
    probe: async (_ip, port) => ({ port: makePort(port, port === 22 ? { service: 'ssh', product: 'OpenSSH', version: '9.9p1' } : {}), flags: {} }),
    inspectTls: async () => null,
    detectNmap: async () => ({ available: false, version: null }),
    runNmap: async () => null,
    ...over
  }
}

const OPTS: ScanOptions = { profile: 'quick', useNmap: true, serviceProbes: true, tlsChecks: true, inScope: (ip) => ip.startsWith('192.168.1.') }

describe('Scanner', () => {
  let store: SqliteStore
  beforeEach(() => { store = new SqliteStore(':memory:') })
  afterEach(() => store.close())

  it('scans in-scope targets, persists, and reports new findings / ports / first scans', async () => {
    let open: Record<string, number[]> = { '192.168.1.10': [22, 23], '192.168.1.11': [80] }
    const states: boolean[] = []
    const scanner = new Scanner(store, fakeDeps(open, { scanPorts: async (ip) => open[ip] ?? [] }), (s) => states.push(s.scanning))
    const targets = [
      { mac: 'AA:00:00:00:00:10', ip: '192.168.1.10', system: 'a' },
      { mac: 'AA:00:00:00:00:11', ip: '192.168.1.11', system: 'b' },
      { mac: 'AA:00:00:00:00:99', ip: '8.8.8.8', system: 'out-of-scope' }
    ]
    const r1 = (await scanner.run(targets, OPTS))!
    expect(r1.scanned.map((s) => s.scan.ip).sort()).toEqual(['192.168.1.10', '192.168.1.11'])
    expect([...r1.firstScanMacs].sort()).toEqual(['AA:00:00:00:00:10', 'AA:00:00:00:00:11'])
    expect(r1.newFindings.map((f) => f.id)).toEqual(['EXPOSURE-23'])
    expect(states[0]).toBe(true)
    expect(states.at(-1)).toBe(false)

    const st = scanner.state()
    expect(st.scanning).toBe(false)
    expect(st.findings).toHaveLength(1)
    expect(st.hosts).toHaveLength(2)
    expect(st.history).toHaveLength(1)
    expect(st.history[0]!.counts.High).toBe(1)

    // telnet closed, redis opened
    open = { '192.168.1.10': [22, 6379], '192.168.1.11': [80] }
    const r2 = (await scanner.run(targets, OPTS))!
    expect(r2.firstScanMacs.size).toBe(0)
    expect(r2.newPorts).toEqual([{ mac: 'AA:00:00:00:00:10', ip: '192.168.1.10', port: 6379, service: null }])
    expect(r2.resolvedKeys).toEqual(['AA:00:00:00:00:10|EXPOSURE-23|23'])
    expect(r2.newFindings.map((f) => f.id)).toEqual(['EXPOSURE-6379'])
    expect(scanner.state().findings.map((f) => f.id)).toEqual(['EXPOSURE-6379'])
  })

  it('refuses concurrent runs, supports cancel, and never leaves scanning stuck', async () => {
    let release!: () => void
    const gate = new Promise<void>((r) => { release = r })
    const scanner = new Scanner(store, fakeDeps({}, {
      scanPorts: async (_ip, _p, o) => {
        await Promise.race([gate, new Promise((r) => o.signal?.addEventListener('abort', r))])
        return [23]
      }
    }), () => {})
    const p = scanner.run([{ mac: 'AA:00:00:00:00:10', ip: '192.168.1.10', system: 'a' }], OPTS)
    await new Promise((r) => setTimeout(r, 5))
    expect(scanner.running).toBe(true)
    expect(await scanner.run([], OPTS)).toBeNull()
    scanner.cancel()
    const r = (await p)!
    release()
    expect(r.cancelled).toBe(true)
    expect(r.scanned).toHaveLength(0) // interrupted host not persisted
    expect(scanner.running).toBe(false)
    expect(scanner.state().lastError).toBe('Scan cancelled')
    expect(store.listFindings()).toHaveLength(0)
  })

  it('survives a throwing dependency', async () => {
    const scanner = new Scanner(store, fakeDeps({}, { scanPorts: async () => { throw new Error('EMFILE') } }), () => {})
    const r = (await scanner.run([{ mac: 'AA:00:00:00:00:10', ip: '192.168.1.10', system: 'a' }], OPTS))!
    expect(r.scanned).toHaveLength(0)
    expect(scanner.state()).toMatchObject({ scanning: false, lastError: '1 host could not be scanned' })
  })

  it('merges nmap results when available', async () => {
    const xml = '<nmaprun><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.9p1"/></port></nmaprun>'
    const deps = fakeDeps({ '192.168.1.10': [22] }, { detectNmap: async () => ({ available: true, version: '7.95' }), runNmap: async () => xml })
    const out = await scanHost(T, { ...OPTS, nmapAvailable: true }, deps)
    expect(out.scan.openPorts[0]).toMatchObject({ product: 'OpenSSH', version: '8.9p1' })
    expect(out.findings.map((f) => f.id)).toContain('CVE-2024-6387')
  })
})

describe('network I/O against loopback', () => {
  const servers: net.Server[] = []
  afterEach(() => { for (const s of servers.splice(0)) s.close() })
  const listen = (onConn: (s: net.Socket) => void) =>
    new Promise<number>((resolve) => {
      const srv = net.createServer(onConn)
      servers.push(srv)
      srv.listen(0, '127.0.0.1', () => resolve((srv.address() as net.AddressInfo).port))
    })

  it('tcpConnect / scanPorts distinguish open and closed', async () => {
    const port = await listen((s) => s.end())
    expect(await tcpConnect('127.0.0.1', port, 500)).toBe(true)
    const closed = await listen(() => {})
    servers.pop()!.close()
    await new Promise((r) => setTimeout(r, 20))
    expect(await scanPorts('127.0.0.1', [closed, port], { timeoutMs: 500, concurrency: 4 })).toEqual([port])
  })

  it('exchange reads greetings and request/response, bounded by maxBytes', async () => {
    const greet = await listen((s) => s.end('SSH-2.0-OpenSSH_9.6\r\n'))
    expect((await exchange('127.0.0.1', greet))!.toString()).toBe('SSH-2.0-OpenSSH_9.6\r\n')
    const echo = await listen((s) => s.on('data', (d) => s.end(Buffer.concat([d, Buffer.alloc(100, 65)]))))
    const r = await exchange('127.0.0.1', echo, { send: 'PING\r\n', maxBytes: 10 })
    expect(r!.toString()).toBe('PING\r\nAAAA')
    const silent = await listen(() => {})
    const t0 = Date.now()
    expect((await exchange('127.0.0.1', silent, { timeoutMs: 200 }))!.length).toBe(0)
    expect(Date.now() - t0).toBeLessThan(1000)
  })

  it('probeService identifies redis-without-auth via a fake server', async () => {
    const port = await listen((s) => s.on('data', () => s.end('+PONG\r\n')))
    // map the fake server's ephemeral port onto 6379 semantics by wrapping exchange
    const res = await probeService('127.0.0.1', 6379, undefined, (ip, _p, o) => exchange(ip, port, o))
    expect(res.flags.redis).toBe('open')
    expect(res.port.product).toBe('Redis')
  })

  it('probeService detects anonymous FTP', async () => {
    const port = await listen((s) => {
      s.write('220 (vsFTPd 3.0.3)\r\n')
      s.on('data', (d) => {
        const t = d.toString()
        if (t.includes('PASS')) s.end('331 Please specify the password.\r\n230 Login successful.\r\n')
      })
    })
    const res = await probeService('127.0.0.1', 21, undefined, (ip, _p, o) => exchange(ip, port, o))
    expect(res.port).toMatchObject({ product: 'vsftpd', version: '3.0.3' })
    expect(res.flags.ftpAnonymous).toBe(true)
  })

  it('probeService detects anonymous MQTT and ends the session cleanly', async () => {
    let received = Buffer.alloc(0)
    const port = await listen((s) => s.on('data', (d) => {
      received = Buffer.concat([received, d])
      if (received[0] === 0x10) s.write(Buffer.from([0x20, 0x02, 0x00, 0x00]))
      if (received.subarray(-2).equals(Buffer.from([0xe0, 0x00]))) s.end()
    }))
    const res = await probeService('127.0.0.1', 1883, undefined, (ip, _p, o) => exchange(ip, port, o))
    expect(res.flags.mqtt).toBe('anonymous')
    expect(received.subarray(-2)).toEqual(Buffer.from([0xe0, 0x00]))
  })
})
