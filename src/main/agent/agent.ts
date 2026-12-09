// The Agent: owns the schedulers and wires discovery → threats, scanning → threats, persistence and pushes.
// Electron-free (everything platform-specific is injected) so the full pipeline is testable.
import type {
  AgentStatus, DeepPartial, Device, DeviceUpdate, Host, NetStats, NetworkInfo, PresenceSession, ScanRequest,
  ScanResult, Settings, ThreatEvent, ThreatsState
} from '@shared/types'
import { DEFAULT_SETTINGS, SCAN_PROFILES } from '@shared/types'
import type { Store } from './store/store'
import type { Logger } from '../logger'
import { Loop } from './scheduler'
import { NetStatsAccumulator } from './netstats'
import { mergeSettings, sanitizeSettings } from './settings'
import { runSweep, type SweepContext, type SweepDeps } from './network/sweep'
import { EMPTY_REGISTRY, acceptGatewayMac, observeNetwork, resolveNetworkId, type NetworkRegistry } from './network/registry'
import { Scanner, type ScanTarget, type ScannerDeps } from './scan/scanner'
import { ThreatEngine, notifiable, summarizeForNotification } from './threats/engine'
import { displayName, evaluateScan, evaluateSweep } from './threats/rules'
import { hostToDevice, sortDevices } from './projection'
import { inSubnet } from './util/ip'
import { interfaceStillActive } from './network/iface'
import type { SsdpDescription } from './identify/ssdp'

export type Channel = 'devices' | 'stats' | 'scan' | 'threats' | 'settings' | 'network' | 'status' | 'navigate'

export interface AgentHost {
  broadcast(channel: Channel, payload: unknown): void
  notify(title: string, body: string, view: string): void
}

export interface AgentDeps {
  store: Store
  sweep: SweepDeps
  scanner: ScannerDeps
  netStats(): Promise<{ rxMbps: number; txMbps: number }>
  now(): number
  log: Logger
  host: AgentHost
}

const DAY = 86_400_000

/**
 * `GATEWAY_MAC_CHANGE|<networkId>|<mac>` → networkId. The id can itself contain '|' (a signature
 * `ssid|cidr|gw` when the gateway MAC was unknown on first sight), and MACs never do. Pure.
 */
export function gatewayMacEventNetwork(fingerprint: string): string {
  const body = fingerprint.slice(fingerprint.indexOf('|') + 1)
  return body.slice(0, body.lastIndexOf('|'))
}
/** What the Network view's "Anomalies" trend counts: Critical/High events that are not informational. */
const isAnomaly = (e: ThreatEvent) => (e.sev === 'Critical' || e.sev === 'High') && e.rule !== 'BASELINE' && e.rule !== 'NETWORK_CHANGE' && e.rule !== 'IP_CHANGED'
const STATS_MS = 3_000
const KV = { settings: 'settings', registry: 'network.registry', lastSweep: 'sweep.lastAt' } as const

export class Agent {
  private readonly store: Store
  private readonly engine: ThreatEngine
  private readonly scanner: Scanner
  private readonly acc = new NetStatsAccumulator(12)
  private settings: Settings
  private registry: NetworkRegistry
  private ctx: SweepContext | null = null
  private readonly ssdpCache = new Map<string, { at: number; desc: SsdpDescription | null }>()
  private readonly openSessions = new Set<string>()
  private readonly scanQueue = new Set<string>()
  /** Bumped by clearData(): work started before a wipe must not write its results back. */
  private dataEpoch = 0
  /** Bumped by clearData() and forgetDevice(): an in-flight sweep must not resurrect hosts. */
  private hostEpoch = 0
  private status: AgentStatus = {
    monitoring: false, sweeping: false, lastSweepAt: null, lastSweepMs: null, nextSweepAt: null,
    nmapAvailable: false, nmapVersion: null, lastError: null
  }
  private readonly sweepLoop: Loop
  private readonly statsLoop: Loop
  private readonly autoScanLoop: Loop
  private readonly maintenanceLoop: Loop
  private stopped = false

  constructor(private readonly d: AgentDeps) {
    this.store = d.store
    this.settings = sanitizeSettings(this.store.getKv(KV.settings) ?? DEFAULT_SETTINGS)
    this.registry = this.store.getKv<NetworkRegistry>(KV.registry) ?? EMPTY_REGISTRY()
    this.status.lastSweepAt = this.store.getKv<number>(KV.lastSweep)
    this.engine = new ThreatEngine(this.store, d.now)
    this.scanner = new Scanner(this.store, d.scanner, (r) => this.d.host.broadcast('scan', r))
    const onError = (what: string) => (e: unknown) => this.d.log.error(`${what} failed`, e)
    this.sweepLoop = new Loop({ run: () => this.sweep(), intervalMs: () => this.settings.sweepIntervalSec * 1000, onError: onError('sweep') })
    this.statsLoop = new Loop({ run: () => this.sampleStats(), intervalMs: () => STATS_MS, onError: onError('stats') })
    this.autoScanLoop = new Loop({
      run: () => this.scan({}).then(() => undefined),
      intervalMs: () => (this.settings.autoScanIntervalMin > 0 ? this.settings.autoScanIntervalMin * 60_000 : Infinity),
      onError: onError('auto-scan')
    })
    this.maintenanceLoop = new Loop({ run: async () => this.maintenance(), intervalMs: () => 6 * 3_600_000, onError: onError('maintenance') })
  }

  // ------------------------------------------------------------------ lifecycle

  start(): void {
    this.stopped = false
    this.closeStaleSessions()
    this.status.monitoring = true
    this.sweepLoop.start()
    this.statsLoop.start()
    this.autoScanLoop.start(false)
    this.maintenanceLoop.start()
    void this.scanner.refreshNmap().then((info) => {
      this.status.nmapAvailable = info.available
      this.status.nmapVersion = info.version
      this.pushStatus()
    }).catch(() => {})
    this.d.log.info('agent started')
  }

  stop(): void {
    if (this.stopped) return
    this.stopped = true
    this.status.monitoring = false
    this.sweepLoop.stop()
    this.statsLoop.stop()
    this.autoScanLoop.stop()
    this.maintenanceLoop.stop()
    this.scanner.cancel()
    const now = this.d.now()
    for (const mac of this.openSessions) this.store.closeSession(mac, now)
    this.openSessions.clear()
    this.d.log.info('agent stopped')
  }

  /** Sessions left open by a previous run (crash / quit) end at the last confirmed sweep. */
  private closeStaleSessions(): void {
    const end = this.status.lastSweepAt ?? this.d.now()
    for (const h of this.store.listHosts()) this.store.closeSession(h.mac, end)
  }

  // ------------------------------------------------------------------ sweep

  rescan(): void {
    this.sweepLoop.trigger()
  }

  async sweep(): Promise<void> {
    if (this.stopped) return
    const started = this.d.now()
    this.status.sweeping = true
    this.pushStatus()
    const epoch = this.hostEpoch
    try {
      const prevHosts = this.store.listHosts()
      const openPorts = new Map(this.store.listHostScans().map((s) => [s.mac, s.openPorts.map((p) => p.port)]))
      const out = await runSweep(
        {
          prevHosts, settings: this.settings, openPorts, ssdpCache: this.ssdpCache,
          resolveNetworkId: (sig, gw) => resolveNetworkId(this.registry, sig, gw)
        },
        this.d.sweep
      )
      // Data cleared or a device forgotten while we were sweeping: these results predate that.
      if (this.stopped || epoch !== this.hostEpoch) return
      if (!out) {
        this.status.lastError = 'No active network interface — connect to a network to start monitoring.'
        if (this.scanner.running) this.scanner.cancel()
        this.ctx = null
        this.d.host.broadcast('network', this.networkInfo())
        return
      }
      const now = this.d.now()
      const prevCtx = this.ctx
      if (prevCtx && this.scanner.running && (prevCtx.networkId !== out.context.networkId || prevCtx.cidr !== out.context.cidr ||
        prevCtx.iface.ip !== out.context.iface.ip)) {
        this.d.log.warn('network changed during a scan — cancelling it')
        this.scanner.cancel()
      }
      this.ctx = out.context
      const known = this.registry.networks[out.context.networkId] ?? null
      const lastNetworkId = this.registry.current

      this.store.upsertHosts(out.hosts)
      this.updateSessions(out.hosts, now)

      const result = evaluateSweep({
        ctx: out.context, known, lastNetworkId, prevHosts, hosts: out.hosts, transitions: out.transitions, multiIp: out.multiIp
      })
      const inserted = this.engine.apply(result)

      this.registry = observeNetwork(this.registry, out.context, now)
      this.store.setKv(KV.registry, this.registry)

      const here = out.hosts.filter((h) => h.networkId === out.context.networkId)
      this.store.addSample(now, here.filter((h) => h.online).length, here.length)
      this.status.lastSweepAt = now
      this.status.lastSweepMs = now - started
      this.status.lastError = null
      this.store.setKv(KV.lastSweep, now)

      this.notify(inserted)
      this.pushAll()

      // scan devices that just joined (never on a brand-new network: that's the baseline)
      if (this.settings.scanNewDevices && known) {
        for (const c of result.candidates) if (c.rule === 'NEW_DEVICE' && c.hostMac) this.scanQueue.add(c.hostMac)
      }
      this.drainScanQueue()
    } catch (e) {
      this.status.lastError = e instanceof Error ? e.message : String(e)
      throw e
    } finally {
      this.status.sweeping = false
      this.status.nextSweepAt = this.d.now() + this.settings.sweepIntervalSec * 1000
      this.pushStatus()
    }
  }

  private updateSessions(hosts: Host[], now: number): void {
    for (const h of hosts) {
      if (h.online && !this.openSessions.has(h.mac)) {
        this.store.openSession(h.mac, now)
        this.openSessions.add(h.mac)
      } else if (!h.online && this.openSessions.has(h.mac)) {
        this.store.closeSession(h.mac, h.lastSeen)
        this.openSessions.delete(h.mac)
      }
    }
  }

  private drainScanQueue(): void {
    if (this.scanQueue.size === 0 || this.scanner.running) return
    const macs = [...this.scanQueue]
    this.scanQueue.clear()
    void this.scan({ macs, profile: 'quick' }).catch((e) => this.d.log.error('new-device scan failed', e))
  }

  // ------------------------------------------------------------------ scan

  /**
   * Scope lock at scan time: the cached sweep context may be stale (the machine can change networks
   * between sweeps). Confirm the interface still holds our address/netmask and the gateway still
   * answers with the MAC we recorded, otherwise re-sweep instead of scanning someone else's LAN.
   */
  private async scopeStillValid(ctx: SweepContext): Promise<boolean> {
    if (!interfaceStillActive(this.d.sweep.getInterfaces(), ctx.iface.ip, ctx.iface.netmask)) return false
    const gw = await this.d.sweep.getGatewayIp()
    if (gw !== ctx.gatewayIp) return false
    if (!gw || !ctx.gatewayMac) return true
    const macOf = async () => (await this.d.sweep.readNeighbors()).find((n) => n.ip === gw)?.mac ?? null
    let mac = await macOf()
    if (!mac) {
      await this.d.sweep.tcpPing(gw).catch(() => null) // repopulates the ARP entry
      mac = await macOf()
    }
    return !mac || mac === ctx.gatewayMac
  }

  async scan(req: ScanRequest = {}): Promise<void> {
    const ctx = this.ctx
    if (!ctx || this.stopped || this.scanner.running) return
    if (!(await this.scopeStillValid(ctx))) {
      this.d.log.warn('scan refused: the network changed since the last sweep')
      this.status.lastError = 'Network changed — re-discovering before scanning.'
      this.ctx = null
      this.pushStatus()
      this.sweepLoop.trigger()
      return
    }
    const dataEpoch = this.dataEpoch
    const profile = req.profile && SCAN_PROFILES.includes(req.profile) ? req.profile : this.settings.scanProfile
    const wanted = Array.isArray(req.macs) ? new Set(req.macs.filter((m) => typeof m === 'string')) : null
    const targets: ScanTarget[] = this.store
      .listHosts()
      .filter((h) => h.online && h.networkId === ctx.networkId && (!wanted || wanted.has(h.mac)))
      .map((h) => ({ mac: h.mac, ip: h.ip, system: displayName(h) }))
    const report = await this.scanner.run(targets, {
      profile,
      useNmap: this.settings.useNmap,
      serviceProbes: this.settings.serviceProbes,
      tlsChecks: this.settings.tlsChecks,
      inScope: (ip) => inSubnet(ip, ctx.cidr) && ip !== '0.0.0.0' && this.ctx?.networkId === ctx.networkId &&
        interfaceStillActive(this.d.sweep.getInterfaces(), ctx.iface.ip, ctx.iface.netmask),
      keep: (mac) => dataEpoch === this.dataEpoch && this.store.getHost(mac) !== null,
      isCurrent: () => dataEpoch === this.dataEpoch && !this.stopped
    })
    if (!report) return // already running
    if (dataEpoch !== this.dataEpoch) {
      this.pushAll()
      return
    }
    this.status.nmapAvailable = this.scanner.state().nmapAvailable
    const inserted = this.engine.apply(evaluateScan(report, this.store.listHosts()))
    this.notify(inserted)
    this.pushAll()
    this.drainScanQueue()
  }

  cancelScan(): void {
    this.scanner.cancel()
  }

  // ------------------------------------------------------------------ stats / maintenance

  private async sampleStats(): Promise<void> {
    const { rxMbps, txMbps } = await this.d.netStats()
    this.acc.push(rxMbps, txMbps)
    this.d.host.broadcast('stats', this.stats())
  }

  maintenance(): void {
    const before = this.d.now() - this.settings.retentionDays * DAY
    this.store.prune(before)
  }

  // ------------------------------------------------------------------ queries

  networkInfo(): NetworkInfo {
    const c = this.ctx
    return {
      iface: c?.iface.name ?? null,
      ip: c?.iface.ip ?? null,
      mac: c?.iface.mac ?? null,
      netmask: c?.iface.netmask ?? null,
      cidr: c?.cidr ?? null,
      gatewayIp: c?.gatewayIp ?? null,
      gatewayMac: c?.gatewayMac ?? null,
      dnsServers: c?.dnsServers ?? [],
      ssid: c?.ssid ?? null,
      networkId: c?.networkId ?? null,
      scopeSize: c?.targets.length ?? 0
    }
  }

  agentStatus(): AgentStatus {
    return { ...this.status, nextSweepAt: this.sweepLoop.nextAt ?? this.status.nextSweepAt }
  }

  /** Devices of the network being monitored (other networks' inventories stay stored, not shown). */
  devices(): Device[] {
    const current = this.ctx?.networkId ?? this.registry.current
    const hosts = this.store.listHosts().filter((h) => !current || h.networkId === current || h.networkId === null || h.isSelf)
    const scans = new Map(this.store.listHostScans().map((s) => [s.mac, s]))
    const findings = this.store.listFindings()
    const uptime = this.store.uptimeShares(this.d.now(), DAY)
    const devs = hosts.map((h) => hostToDevice(h, scans.get(h.mac), findings, uptime.get(h.mac) ?? null))
    return sortDevices(devs, new Map(hosts.map((h) => [h.mac, h])), this.ctx?.networkId ?? this.registry.current)
  }

  stats(): NetStats {
    return this.acc.snapshot(this.store.listSamples(24), this.store.eventsPerHour(this.d.now(), 12, isAnomaly))
  }

  scanState(): ScanResult {
    return this.scanner.state()
  }

  threats(): ThreatsState {
    return this.engine.state()
  }

  getSettings(): Settings {
    return this.settings
  }

  history(mac: unknown): PresenceSession[] {
    if (typeof mac !== 'string') return []
    return this.store.listSessions(mac, this.d.now() - 7 * DAY)
  }

  // ------------------------------------------------------------------ mutations

  updateSettings(patch: DeepPartial<Settings> | unknown): Settings {
    const prev = this.settings
    this.settings = mergeSettings(prev, patch)
    this.store.setKv(KV.settings, this.settings)
    if (prev.sweepIntervalSec !== this.settings.sweepIntervalSec) this.sweepLoop.reschedule()
    if (prev.autoScanIntervalMin !== this.settings.autoScanIntervalMin) this.autoScanLoop.reschedule()
    if (prev.retentionDays !== this.settings.retentionDays) this.maintenance()
    this.d.host.broadcast('settings', this.settings)
    this.pushStatus()
    return this.settings
  }

  updateDevice(mac: unknown, patch: unknown): Device | null {
    if (typeof mac !== 'string' || typeof patch !== 'object' || patch === null) return null
    const h = this.store.getHost(mac)
    if (!h) return null
    const p = patch as DeviceUpdate
    const next: Host = { ...h }
    if ('customName' in p) {
      const n = typeof p.customName === 'string' ? p.customName.trim().slice(0, 64) : ''
      next.customName = n || null
    }
    if (typeof p.notes === 'string') next.notes = p.notes.slice(0, 2000)
    if (typeof p.trusted === 'boolean') {
      next.trusted = p.trusted
      if (p.trusted) this.engine.acknowledge(this.liveEventIds((e) => e.rule === 'NEW_DEVICE' && e.hostMac === mac))
    }
    this.store.upsertHosts([next])
    this.pushAll()
    return this.devices().find((d) => d.mac === mac) ?? null
  }

  forgetDevice(mac: unknown): void {
    if (typeof mac !== 'string') return
    const h = this.store.getHost(mac)
    if (!h || h.isSelf) return
    this.hostEpoch++
    this.scanQueue.delete(mac)
    this.engine.resolveForHost(mac)
    this.store.deleteHost(mac)
    this.openSessions.delete(mac)
    this.ssdpCache.delete(mac)
    this.pushAll()
  }

  acknowledge(ids: unknown): void {
    if (!Array.isArray(ids)) return
    const acked = this.engine.acknowledge(ids.filter((x): x is string => typeof x === 'string'))
    this.afterAcknowledge(acked)
  }

  acknowledgeAll(): void {
    this.afterAcknowledge(this.engine.acknowledgeAll())
  }

  resolve(ids: unknown): void {
    if (!Array.isArray(ids)) return
    this.engine.resolve(ids.filter((x): x is string => typeof x === 'string'))
    this.pushAll()
  }

  /** Acknowledging has meaning: a new device becomes trusted; a new gateway MAC becomes the baseline. */
  private afterAcknowledge(acked: ThreatEvent[]): void {
    const trust: Host[] = []
    for (const e of acked) {
      if (e.rule === 'NEW_DEVICE' && e.hostMac) {
        const h = this.store.getHost(e.hostMac)
        if (h && !h.trusted) trust.push({ ...h, trusted: true })
      }
      if (e.rule === 'GATEWAY_MAC_CHANGE' && e.hostMac && !e.fingerprint.includes('|multi|')) {
        const networkId = gatewayMacEventNetwork(e.fingerprint)
        this.registry = acceptGatewayMac(this.registry, networkId, e.hostMac)
        this.store.setKv(KV.registry, this.registry)
      }
    }
    if (trust.length) this.store.upsertHosts(trust)
    this.pushAll()
  }

  private liveEventIds(pred: (e: ThreatEvent) => boolean): string[] {
    return this.store.listEventsByStatus(['open']).filter(pred).map((e) => e.id)
  }

  clearData(): void {
    this.dataEpoch++
    this.hostEpoch++
    this.scanner.cancel()
    this.store.clearData()
    this.registry = EMPTY_REGISTRY()
    this.ssdpCache.clear()
    this.openSessions.clear()
    this.scanQueue.clear()
    this.ctx = null
    this.status.lastSweepAt = null
    this.pushAll()
    this.sweepLoop.trigger()
  }

  // ------------------------------------------------------------------ pushes

  private notify(events: ThreatEvent[]): void {
    const n = this.settings.notifications
    const msg = summarizeForNotification(notifiable(events, n.enabled, n.minSeverity))
    if (msg) this.d.host.notify(msg.title, msg.body, 'alerts')
  }

  private pushStatus(): void {
    this.d.host.broadcast('status', this.agentStatus())
  }

  private pushAll(): void {
    const b = (c: Channel, v: unknown) => this.d.host.broadcast(c, v)
    b('devices', this.devices())
    b('threats', this.threats())
    b('scan', this.scanState())
    b('network', this.networkInfo())
    b('stats', this.stats())
  }
}
