import type { Finding, HostScan, OpenPort, ScanProfile, ScanResult, TlsInfo } from '@shared/types'
import type { Store } from '../store/store'
import { mapLimit } from '../util/pool'
import { PROFILE_PORTS, PROFILE_TIMING, TLS_PORTS } from './ports'
import type { ProbeFlags, ProbeResult } from './probes'
import { HTTPS_PORTS } from './probes'
import type { NmapInfo } from './nmap'
import { parseNmapXml } from './nmap'
import { buildFindings, countBySeverity, hostSecurityScore, sortFindings, worstSeverity } from './findings'

export interface ScanTarget {
  mac: string
  ip: string
  system: string
  /** Ports never reported for this host (VANTA's own tripwire listeners on this computer). */
  skipPorts?: number[]
}

export interface ScannerDeps {
  now(): number
  scanPorts(ip: string, ports: readonly number[], opts: { timeoutMs: number; concurrency: number; signal?: AbortSignal }): Promise<number[]>
  probe(ip: string, port: number, signal?: AbortSignal): Promise<ProbeResult>
  inspectTls(ip: string, port: number): Promise<TlsInfo | null>
  detectNmap(): Promise<NmapInfo>
  runNmap(ip: string, ports: number[], signal?: AbortSignal): Promise<string | null>
}

export interface ScanOptions {
  profile: ScanProfile
  useNmap: boolean
  serviceProbes: boolean
  tlsChecks: boolean
  /** Scope guard: checked for every target at the start, and again just before each host is touched. */
  inScope(ip: string): boolean
  /** Persist only hosts that still exist when the scan ends (a host may be forgotten mid-scan). */
  keep?(mac: string): boolean
  /** False when the data the scan started from was wiped mid-scan: nothing is persisted then. */
  isCurrent?(): boolean
}

export interface HostOutcome {
  scan: HostScan
  findings: Finding[]
}

const HOST_CONCURRENCY = 4

/** Merge nmap's view of a port over the probe's (nmap wins for product/version; probe keeps banner if nmap has none). */
export function mergePort(probe: OpenPort, nmap: OpenPort | undefined): OpenPort {
  if (!nmap) return probe
  return {
    port: probe.port,
    service: nmap.service ?? probe.service,
    product: nmap.product ?? probe.product,
    version: nmap.version ?? probe.version,
    banner: probe.banner ?? nmap.banner,
    cpe: nmap.cpe.length ? nmap.cpe : probe.cpe,
    tls: probe.tls
  }
}

export async function scanHost(
  target: ScanTarget,
  opts: ScanOptions & { nmapAvailable: boolean },
  deps: ScannerDeps,
  signal?: AbortSignal
): Promise<HostOutcome> {
  const timing = PROFILE_TIMING[opts.profile]
  const skip = new Set(target.skipPorts ?? [])
  const open = (await deps.scanPorts(target.ip, PROFILE_PORTS[opts.profile].filter((p) => !skip.has(p)), { ...timing, signal }))
    .filter((p) => !skip.has(p))
  const flags = new Map<number, ProbeFlags>()
  let ports: OpenPort[] = open.map((port) => ({ port, service: null, product: null, version: null, banner: null, cpe: [], tls: null }))

  if (opts.serviceProbes && !signal?.aborted) {
    const results = await mapLimit(open, 6, (p) => deps.probe(target.ip, p, signal), signal)
    ports = ports.map((p, i) => {
      const r = results[i]
      if (!r) return p
      flags.set(p.port, r.flags)
      return r.port
    })
  }

  if (opts.useNmap && opts.nmapAvailable && open.length > 0 && !signal?.aborted) {
    const xml = await deps.runNmap(target.ip, open, signal)
    if (xml) {
      const byPort = new Map(parseNmapXml(xml).map((p) => [p.port, p]))
      ports = ports.map((p) => mergePort(p, byPort.get(p.port)))
    }
  }

  if (opts.tlsChecks && !signal?.aborted) {
    const tlsPorts = ports.filter((p) => TLS_PORTS.has(p.port) || HTTPS_PORTS.has(p.port) || /ssl|https|tls/i.test(p.service ?? ''))
    const infos = await mapLimit(tlsPorts, 3, (p) => deps.inspectTls(target.ip, p.port), signal)
    const byPort = new Map(tlsPorts.map((p, i) => [p.port, infos[i] ?? null]))
    ports = ports.map((p) => (byPort.has(p.port) ? { ...p, tls: byPort.get(p.port) ?? null } : p))
  }

  const now = deps.now()
  const findings = buildFindings(target, ports, flags, now)
  return {
    scan: {
      mac: target.mac,
      ip: target.ip,
      scannedAt: now,
      openPorts: ports,
      findingKeys: findings.map((f) => f.key),
      worstSeverity: worstSeverity(findings),
      securityScore: hostSecurityScore(findings)
    },
    findings
  }
}

export interface NewPort {
  mac: string
  ip: string
  port: number
  service: string | null
}

export interface ScanReport {
  cancelled: boolean
  scanned: HostOutcome[]
  /** Findings that became active in this run (keys not active before). */
  newFindings: Finding[]
  /** Ports newly open on hosts that had a previous scan. */
  newPorts: NewPort[]
  /** Hosts scanned for the first time (their findings are summarised, not alerted one by one). */
  firstScanMacs: Set<string>
  resolvedKeys: string[]
}

/**
 * Stateful scan orchestrator: one run at a time, cancellable, progress pushed via `emit`.
 * Persistence goes through the Store so results survive restarts.
 */
export class Scanner {
  private abort: AbortController | null = null
  private progress: ScanResult['progress'] = null
  private profile: ScanProfile | null = null
  private lastDurationMs: number | null = null
  private lastError: string | null = null
  private nmapAvailable = false

  constructor(
    private readonly store: Store,
    private readonly deps: ScannerDeps,
    private readonly emit: (r: ScanResult) => void
  ) {
    this.lastDurationMs = store.getKv<number>('scan.lastDurationMs')
  }

  get running(): boolean {
    return this.abort !== null
  }

  state(): ScanResult {
    const hosts = this.store.listHostScans()
    const lastScanAt = hosts.reduce<number | null>((m, h) => (m === null || h.scannedAt > m ? h.scannedAt : m), null)
    return {
      scanning: this.running,
      progress: this.progress,
      profile: this.profile,
      lastScanAt: this.store.getKv<number>('scan.lastScanAt') ?? lastScanAt,
      lastDurationMs: this.lastDurationMs,
      lastError: this.lastError,
      nmapAvailable: this.nmapAvailable,
      findings: sortFindings(this.store.listFindings()),
      hosts,
      history: this.store.listScanHistory(30)
    }
  }

  async refreshNmap(): Promise<NmapInfo> {
    const info = await this.deps.detectNmap()
    this.nmapAvailable = info.available
    return info
  }

  cancel(): void {
    this.abort?.abort()
  }

  /** Returns null when a scan is already running. */
  async run(targets: ScanTarget[], opts: ScanOptions): Promise<ScanReport | null> {
    if (this.abort) return null
    const abort = new AbortController()
    this.abort = abort
    const started = this.deps.now()
    const inScope = targets.filter((t) => opts.inScope(t.ip))
    this.profile = opts.profile
    this.lastError = null
    this.progress = { done: 0, total: inScope.length, current: null }
    const scanned: HostOutcome[] = []
    let failures = 0
    let scopeLost = false

    try {
      this.emit(this.state())
      const nmap = opts.useNmap ? await this.refreshNmap() : { available: false, version: null }
      await mapLimit(inScope, HOST_CONCURRENCY, async (t) => {
        if (abort.signal.aborted) return
        if (!opts.inScope(t.ip)) {
          // The network changed under us: stop rather than touch an address that is no longer ours.
          scopeLost = true
          abort.abort()
          return
        }
        this.progress = { ...this.progress!, current: t.ip }
        this.emit(this.state())
        try {
          const outcome = await scanHost(t, { ...opts, nmapAvailable: nmap.available }, this.deps, abort.signal)
          // A host interrupted by cancel has incomplete data — never persist it.
          if (!abort.signal.aborted) scanned.push(outcome)
        } catch {
          failures++
        }
        this.progress = { ...this.progress!, done: this.progress!.done + 1 }
      }, abort.signal)

      const cancelled = abort.signal.aborted
      if (opts.isCurrent && !opts.isCurrent()) {
        this.lastError = 'Scan discarded: data was cleared while it ran'
        return { cancelled: true, scanned: [], newFindings: [], newPorts: [], firstScanMacs: new Set(), resolvedKeys: [] }
      }
      const kept = opts.keep ? scanned.filter((o) => opts.keep!(o.scan.mac)) : scanned
      const report = this.persist(kept, cancelled, started)
      if (failures > 0) this.lastError = `${failures} host${failures === 1 ? '' : 's'} could not be scanned`
      if (cancelled) this.lastError = scopeLost ? 'Network changed — scan stopped' : 'Scan cancelled'
      return report
    } catch (e) {
      this.lastError = e instanceof Error ? e.message : String(e)
      return { cancelled: abort.signal.aborted, scanned, newFindings: [], newPorts: [], firstScanMacs: new Set(), resolvedKeys: [] }
    } finally {
      const end = this.deps.now()
      this.lastDurationMs = end - started
      this.store.setKv('scan.lastDurationMs', this.lastDurationMs)
      this.abort = null
      this.progress = null
      this.emit(this.state())
    }
  }

  private persist(outcomes: HostOutcome[], cancelled: boolean, started: number): ScanReport {
    const now = this.deps.now()
    const prevScans = new Map(this.store.listHostScans().map((s) => [s.mac, s]))
    const activeBefore = this.store.listFindings()
    const scannedMacs = new Set(outcomes.map((o) => o.scan.mac))

    const newPorts: NewPort[] = []
    const firstScanMacs = new Set<string>()
    for (const o of outcomes) {
      const prev = prevScans.get(o.scan.mac)
      if (!prev) {
        firstScanMacs.add(o.scan.mac)
        continue
      }
      const had = new Set(prev.openPorts.map((p) => p.port))
      for (const p of o.scan.openPorts) if (!had.has(p.port)) newPorts.push({ mac: o.scan.mac, ip: o.scan.ip, port: p.port, service: p.service })
    }

    const all = outcomes.flatMap((o) => o.findings)
    const currentKeys = new Set(all.map((f) => f.key))
    const resolvedKeys = activeBefore.filter((f) => scannedMacs.has(f.mac) && !currentKeys.has(f.key)).map((f) => f.key)
    this.store.resolveFindings(resolvedKeys, now)
    const fresh = new Set(this.store.upsertFindings(all))
    this.store.putHostScans(outcomes.map((o) => o.scan))

    if (!cancelled && outcomes.length > 0) {
      this.store.addScanHistory({ ts: now, counts: countBySeverity(this.store.listFindings()) }, now - started)
      this.store.setKv('scan.lastScanAt', now)
    }

    return {
      cancelled,
      scanned: outcomes,
      newFindings: all.filter((f) => fresh.has(f.key)),
      newPorts,
      firstScanMacs,
      resolvedKeys
    }
  }
}
