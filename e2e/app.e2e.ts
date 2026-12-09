import { describe, it, expect, beforeAll, afterAll } from 'vitest'
import { _electron as electron, type ElectronApplication, type Page } from 'playwright'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { createRequire } from 'node:module'

/**
 * Launches the real built app with an isolated data dir and the agent offline (VANTA_OFFLINE=1:
 * no interface → no packets), so this is safe on shared CI runners that are not anyone's LAN.
 */
const root = resolve(import.meta.dirname, '..')
const electronPath = createRequire(import.meta.url)('electron') as unknown as string

let app: ElectronApplication
let win: Page
let dataDir: string
const errors: string[] = []

beforeAll(async () => {
  dataDir = mkdtempSync(join(tmpdir(), 'vanta-e2e-'))
  app = await electron.launch({
    executablePath: electronPath,
    args: [...(process.platform === 'linux' ? ['--no-sandbox'] : []), root],
    env: { ...process.env, VANTA_USER_DATA: dataDir, VANTA_OFFLINE: '1', ELECTRON_RENDERER_URL: '' }
  })
  win = await app.firstWindow()
  win.on('pageerror', (e) => errors.push(`pageerror: ${e.message}`))
  win.on('console', (m) => { if (m.type() === 'error') errors.push(`console: ${m.text()}`) })
  await win.waitForSelector('text=System Health')
})

afterAll(async () => {
  await app?.close()
  rmSync(dataDir, { recursive: true, force: true })
})

describe('VANTA (packaged build, offline agent)', () => {
  it('opens a hardened window', async () => {
    expect(await win.title()).toMatch(/^VANTA/)
    // contextIsolation + sandbox + no nodeIntegration: no Node globals, and the bridge is a frozen copy.
    const iso = await win.evaluate(() => {
      const g = globalThis as { require?: unknown; process?: unknown; module?: unknown }
      const v = window.vanta as unknown as Record<string, unknown>
      let mutated = false
      try { v.ping = () => 'pwned'; mutated = (v.ping as () => unknown)() === 'pwned' } catch { /* frozen */ }
      return { require: typeof g.require, process: typeof g.process, module: typeof g.module, mutated }
    })
    expect(iso).toEqual({ require: 'undefined', process: 'undefined', module: 'undefined', mutated: false })
  })

  it('exposes the typed bridge and a live agent', async () => {
    expect(await win.evaluate(() => window.vanta.ping())).toBe('pong')
    const status = await win.evaluate(() => window.vanta.status.current())
    expect(status.monitoring).toBe(true)
    const info = await win.evaluate(() => window.vanta.app.info())
    expect(info.version).toMatch(/^\d+\.\d+\.\d+/)
  })

  it('reports no network instead of inventing one', async () => {
    await win.waitForFunction(async () => (await window.vanta.status.current()).lastError !== null)
    const net = await win.evaluate(() => window.vanta.network.current())
    expect(net.cidr).toBeNull()
    expect(await win.evaluate(() => window.vanta.devices.list())).toEqual([])
  })

  it('navigates every view without errors', async () => {
    for (const [nav, marker] of [
      ['Threats', 'Live Threat Feed'], ['Alerts & Incidents', 'Acknowledge all'], ['Devices', 'Connected Devices'],
      ['Network', 'Network Topology'], ['Exposure', 'Router edge'], ['Vulnerabilities', 'Active Vulnerabilities'], ['Help & Support', 'What VANTA does'],
      ['Settings', 'Sweep interval'], ['Dashboard', 'System Health']
    ] as const) {
      await win.locator('.nav-item', { hasText: nav }).first().click()
      await win.waitForSelector(`text=${marker}`)
    }
  })

  it('persists settings through the agent', async () => {
    await win.locator('.nav-item', { hasText: 'Settings' }).first().click()
    const toggle = win.getByRole('switch', { name: 'mDNS' })
    const before = await toggle.getAttribute('aria-checked')
    await toggle.click()
    await win.waitForFunction(async (b) => String((await window.vanta.settings.get()).discovery.mdns) !== b, before)
  })

  it('sanitises hostile IPC input in the agent', async () => {
    const s = await win.evaluate(() =>
      window.vanta.settings.update({ sweepIntervalSec: -5, retentionDays: 1e9, scanProfile: 'evil' as never, extra: 1 } as never))
    expect(s.sweepIntervalSec).toBeGreaterThanOrEqual(20)
    expect(s.retentionDays).toBeLessThan(1e9)
    expect(['quick', 'standard', 'extended']).toContain(s.scanProfile)
    expect(s).not.toHaveProperty('extra')
  })

  it('exposes the 1.1 bridge and refuses hostile integration settings', async () => {
    const edge = await win.evaluate(() => window.vanta.edge.current())
    expect(edge.upnp).toBe('not-checked') // offline: no router was contacted
    const canary = await win.evaluate(() => window.vanta.canary.current())
    expect(canary.listening).toEqual([])
    const intel = await win.evaluate(() => window.vanta.intel.current())
    expect(intel.updating).toBe(false)
    const s = await win.evaluate(() =>
      window.vanta.settings.update({ integrations: { webhookUrl: 'file:///etc/passwd', ntfyUrl: 'https://ntfy.sh/t' }, canary: { ports: [22, 70000] } } as never))
    expect(s.integrations.webhookUrl).toBe('')
    expect(s.integrations.ntfyUrl).toBe('https://ntfy.sh/t')
    expect(s.canary.ports.every((p: number) => p >= 1024 && p <= 65535)).toBe(true)
    await win.evaluate(() => window.vanta.settings.update({ integrations: { ntfyUrl: '' } }))
  })

  it('logged no renderer errors', () => {
    expect(errors).toEqual([])
  })
})
