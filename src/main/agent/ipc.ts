// Electron wiring: real OS-backed dependencies, validated IPC handlers, pushes, notifications, report export.
import { app, BrowserWindow, dialog, ipcMain, Notification, type IpcMainInvokeEvent } from 'electron'
import os from 'node:os'
import { join } from 'node:path'
import { writeFile } from 'node:fs/promises'
import si from 'systeminformation'
import { REPORT_FORMATS, type AppInfo, type ReportFormat, type Settings } from '@shared/types'
import type { Logger } from '../logger'
import { Agent, type Channel } from './agent'
import { SqliteStore } from './store/sqliteStore'
import { importLegacyJson } from './store/legacyImport'
import type { SweepDeps } from './network/sweep'
import type { ScannerDeps } from './scan/scanner'
import { getDnsServers, getGatewayIp, getInterfaces, getSsid } from './network/iface'
import { readNeighbors } from './network/neighbors'
import { icmpPing, tcpPing } from './network/liveness'
import { netbiosSweep } from './identify/netbios'
import { mdnsScan } from './identify/mdns'
import { fetchDescription, ssdpDiscover } from './identify/ssdp'
import { reverseDns } from './identify/rdns'
import { lookupVendor } from './identify/vendor'
import { scanPorts } from './scan/connect'
import { probeService } from './scan/probes'
import { inspectTls } from './scan/tls'
import { detectNmap, runNmapXml } from './scan/nmap'
import { toMbps } from './netstats'
import { buildReport, reportFileName } from './report'
import { isTrustedSender } from './security'
import { getDhcpServer } from './network/dhcp'
import { request } from './edge/http'
import { queryNatPmp } from './edge/natpmp'
import { listenCanary } from './canary/listener'
import { KEV_URL } from './intel/kev'

export interface RuntimeOptions {
  log: Logger
  /** Dev-server origin (electron-vite) — the only non-file origin allowed to call IPC. */
  devUrl: string | undefined
  /** Focus the main window and switch views (notification click). */
  navigate(view: string): void
  /** Settings changed (background mode, launch at login). */
  onSettings?(settings: Settings): void
}

export function startRuntime(opts: RuntimeOptions): { agent: Agent; stop(): void } {
  const { log } = opts
  const dataDir = app.getPath('userData')
  const store = new SqliteStore(join(dataDir, 'vanta.db'))
  if (importLegacyJson(join(dataDir, 'vanta-state.json'), store)) log.info('imported legacy JSON state')

  // Dev/E2E only (ignored when packaged): the agent sees no network interface, so it sends no packets.
  // CI runners sit on shared cloud subnets that are not the user's LAN and must never be swept.
  const offline = !app.isPackaged && process.env.VANTA_OFFLINE === '1'
  if (offline) log.warn('VANTA_OFFLINE=1: network discovery and scanning disabled')

  const sweep: SweepDeps = {
    now: Date.now,
    hostname: () => os.hostname(),
    getInterfaces: offline ? () => ({}) : getInterfaces,
    getGatewayIp,
    getDnsServers: () => getDnsServers(),
    getSsid: () => getSsid(),
    getDhcpServer: offline ? async () => null : (iface, ip) => getDhcpServer(iface, ip),
    primeSweep: (targets, names) => netbiosSweep(targets, { names }),
    mdnsScan: () => mdnsScan(2500),
    ssdpDiscover: (bindIp) => ssdpDiscover(2500, bindIp),
    readNeighbors: () => readNeighbors(),
    tcpPing: (ip) => tcpPing(ip),
    icmpPing: (ip) => icmpPing(ip),
    reverseDns: (ips, server) => reverseDns(ips, server),
    fetchDescription,
    lookupVendor
  }
  const scanner: ScannerDeps = {
    now: Date.now,
    scanPorts: (ip, ports, o) => scanPorts(ip, ports, o),
    probe: (ip, port, signal) => probeService(ip, port, signal),
    inspectTls: (ip, port) => inspectTls(ip, port),
    detectNmap: () => detectNmap(),
    runNmap: (ip, ports, signal) => runNmapXml(ip, ports, signal)
  }

  const broadcast = (channel: Channel, payload: unknown) => {
    for (const win of BrowserWindow.getAllWindows()) {
      if (!win.isDestroyed()) win.webContents.send(`vanta:${channel}`, payload)
    }
  }
  const notify = (title: string, body: string, view: string) => {
    if (!Notification.isSupported()) return
    const n = new Notification({ title, body, silent: false })
    n.on('click', () => opts.navigate(view))
    n.show()
  }

  const agent = new Agent({
    store, sweep, scanner, log, now: Date.now, appVersion: app.getVersion(),
    edge: {
      now: Date.now,
      ssdpDiscover: (bindIp) => ssdpDiscover(2500, bindIp),
      httpGet: async (url) => {
        const r = await request(url, { deadlineMs: 4000 })
        return r && r.status < 400 ? r.body : null
      },
      soapPost: (url, action, body) => request(url, {
        method: 'POST', body, deadlineMs: 4000, maxBytes: 65_536,
        headers: { 'Content-Type': 'text/xml; charset="utf-8"', SOAPAction: action }
      }),
      natPmp: (gw) => queryNatPmp(gw)
    },
    canary: { listen: listenCanary },
    fetchJson: async (url) => {
      // The only internet request VANTA makes, and only when the user asks for it.
      if (url !== KEV_URL) throw new Error('unexpected intelligence URL')
      const r = await request(url, { deadlineMs: 30_000, maxBytes: 16 * 1024 * 1024, headers: { Accept: 'application/json' } })
      if (!r) throw new Error('could not reach www.cisa.gov')
      if (r.status !== 200) throw new Error(`www.cisa.gov answered HTTP ${r.status}`)
      return JSON.parse(r.body) as unknown
    },
    post: async (url, body, headers) => {
      const r = await request(url, { method: 'POST', body, headers, deadlineMs: 10_000, maxBytes: 65_536 })
      if (!r) throw new Error('endpoint unreachable')
      return { status: r.status }
    },
    netStats: async () => {
      const s = (await si.networkStats())[0]
      return { rxMbps: toMbps(s?.rx_sec), txMbps: toMbps(s?.tx_sec) }
    },
    host: { broadcast, notify }
  })

  const channels: string[] = []
  const handle = (channel: string, fn: (...args: unknown[]) => unknown) => {
    channels.push(channel)
    ipcMain.handle(channel, async (e: IpcMainInvokeEvent, ...args: unknown[]) => {
      const url = e.senderFrame?.url ?? ''
      if (!isTrustedSender(url, opts.devUrl)) {
        log.warn(`rejected IPC ${channel} from untrusted frame`, url)
        throw new Error('untrusted sender')
      }
      try {
        return await fn(...args)
      } catch (err) {
        log.error(`IPC ${channel} failed`, err)
        throw new Error(err instanceof Error ? err.message : 'internal error', { cause: err })
      }
    })
  }

  const appInfo = (): AppInfo => {
    let username = 'user'
    try {
      username = os.userInfo().username
    } catch {
      // some sandboxed environments have no passwd entry
    }
    return { version: app.getVersion(), platform: process.platform, username, hostname: os.hostname(), dataDir }
  }

  handle('vanta:ping', () => 'pong')
  handle('vanta:app:info', appInfo)
  handle('vanta:app:quit', () => { setImmediate(() => app.quit()) })
  handle('vanta:network:current', () => agent.networkInfo())
  handle('vanta:status:current', () => agent.agentStatus())
  handle('vanta:devices:list', () => agent.devices())
  handle('vanta:devices:rescan', () => { agent.rescan() })
  handle('vanta:devices:update', (mac, patch) => agent.updateDevice(mac, patch))
  handle('vanta:devices:forget', (mac) => { agent.forgetDevice(mac) })
  handle('vanta:devices:history', (mac) => agent.history(mac))
  handle('vanta:stats:current', () => agent.stats())
  handle('vanta:scan:run', (req) => {
    void agent.scan(typeof req === 'object' && req !== null ? req : {}).catch((e) => log.error('scan failed', e))
  })
  handle('vanta:scan:cancel', () => { agent.cancelScan() })
  handle('vanta:scan:current', () => agent.scanState())
  handle('vanta:threats:current', () => agent.threats())
  handle('vanta:threats:acknowledge', (ids) => { agent.acknowledge(ids) })
  handle('vanta:threats:resolve', (ids) => { agent.resolve(ids) })
  handle('vanta:threats:acknowledgeAll', () => { agent.acknowledgeAll() })
  handle('vanta:settings:get', () => agent.getSettings())
  handle('vanta:settings:update', (patch) => {
    const next = agent.updateSettings(patch)
    opts.onSettings?.(next)
    return next
  })
  handle('vanta:data:clear', () => { agent.clearData() })
  handle('vanta:edge:current', () => agent.edgeState())
  handle('vanta:edge:audit', () => { void agent.auditEdge().catch((e) => log.error('edge audit failed', e)) })
  handle('vanta:canary:current', () => agent.canaryStatus())
  handle('vanta:intel:current', () => agent.intelState())
  handle('vanta:intel:updateKev', () => agent.updateKev())
  handle('vanta:integrations:test', () => agent.testIntegrations())
  handle('vanta:report:export', async (format) => {
    if (typeof format !== 'string' || !(REPORT_FORMATS as readonly string[]).includes(format)) throw new Error('invalid format')
    const f = format as ReportFormat
    const win = BrowserWindow.getFocusedWindow() ?? BrowserWindow.getAllWindows()[0]
    const opts2 = {
      title: 'Export VANTA report',
      defaultPath: join(app.getPath('documents'), reportFileName(f, Date.now())),
      filters: [{ name: f.toUpperCase(), extensions: [f] }]
    }
    const res = win ? await dialog.showSaveDialog(win, opts2) : await dialog.showSaveDialog(opts2)
    if (res.canceled || !res.filePath) return { saved: false, path: null }
    const body = buildReport(f, {
      generatedAt: Date.now(), appVersion: app.getVersion(), network: agent.networkInfo(), devices: agent.devices(),
      scan: agent.scanState(), threats: agent.threats()
    })
    await writeFile(res.filePath, body, 'utf8')
    log.info(`report exported (${f})`)
    return { saved: true, path: res.filePath }
  })

  agent.start()

  return {
    agent,
    stop: () => {
      agent.stop()
      for (const c of channels) ipcMain.removeHandler(c)
      store.close()
    }
  }
}
