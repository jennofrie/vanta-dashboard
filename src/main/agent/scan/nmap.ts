import { execFile } from 'node:child_process'
import type { OpenPort } from '@shared/types'
import { decodeEntities } from './banners'

export interface NmapInfo {
  available: boolean
  version: string | null
}

let cached: { at: number; info: NmapInfo } | null = null

/** Detect nmap on PATH (cached for 10 min). */
export function detectNmap(now = Date.now()): Promise<NmapInfo> {
  if (cached && now - cached.at < 600_000) return Promise.resolve(cached.info)
  return new Promise((resolve) => {
    execFile('nmap', ['--version'], { timeout: 5000, windowsHide: true }, (err, stdout) => {
      const m = /Nmap version ([\d.]+)/i.exec(String(stdout ?? ''))
      const info: NmapInfo = err ? { available: false, version: null } : { available: true, version: m ? m[1]! : null }
      cached = { at: now, info }
      resolve(info)
    })
  })
}

/** Exposed for tests. */
export function resetNmapCache(): void {
  cached = null
}

export function nmapArgs(ip: string, ports: number[]): string[] {
  return ['-sV', '-Pn', '-n', '-T4', '--version-light', '--host-timeout', '90s', '-p', ports.join(','), '-oX', '-', ip]
}

/**
 * Run unprivileged service/version detection against already-known open ports of ONE host.
 * Caller is responsible for scope-checking `ip`. Uses execFile (no shell) and supports cancellation.
 */
export function runNmapXml(ip: string, ports: number[], signal?: AbortSignal): Promise<string | null> {
  if (ports.length === 0) return Promise.resolve(null)
  return new Promise((resolve) => {
    execFile('nmap', nmapArgs(ip, ports), { timeout: 120_000, maxBuffer: 8 * 1024 * 1024, windowsHide: true, signal }, (err, stdout) => {
      const out = String(stdout ?? '')
      resolve(!err || out.includes('</nmaprun>') ? out : null)
    })
  })
}

function attrs(tag: string): Record<string, string> {
  const out: Record<string, string> = {}
  for (const m of tag.matchAll(/([\w:-]+)="([^"]*)"/g)) out[m[1]!] = decodeEntities(m[2]!)
  return out
}

/** Parse nmap -oX output for open TCP ports with service/product/version/CPE. */
export function parseNmapXml(xml: string): OpenPort[] {
  const out: OpenPort[] = []
  for (const m of xml.matchAll(/<port\s([^>]*)>([\s\S]*?)<\/port>/g)) {
    const pa = attrs(m[1]!)
    if (pa.protocol !== 'tcp') continue
    const body = m[2]!
    const state = /<state\s([^>]*)\/?>/.exec(body)
    if (!state || attrs(state[1]!).state !== 'open') continue
    const svcTag = /<service\s([^>]*?)\/?>/.exec(body)
    const sa = svcTag ? attrs(svcTag[1]!) : {}
    const cpe = [...body.matchAll(/<cpe>([^<]+)<\/cpe>/g)].map((c) => decodeEntities(c[1]!))
    const version = sa.version ? sa.version.split(/\s+/)[0]! : null
    const banner = [sa.product, sa.version, sa.extrainfo ? `(${sa.extrainfo})` : null].filter(Boolean).join(' ') || null
    const port = Number(pa.portid)
    if (!Number.isInteger(port) || port < 1 || port > 65535) continue
    out.push({
      port,
      service: sa.name ?? null,
      product: sa.product ?? null,
      version,
      banner,
      cpe,
      tls: null
    })
  }
  return out
}
