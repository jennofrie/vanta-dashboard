import { createRequire } from 'node:module'
import { isIPv4 } from '../util/ip'

// bonjour-service is CJS; load via require so the ESM main bundle resolves it at runtime.
const requireCjs = createRequire(import.meta.url)

export interface MdnsInfo {
  hostname: string | null
  services: string[]
  /** Model hints from TXT records (Apple model ids, Chromecast md=, printer ty=, …). */
  models: string[]
  /** Human-friendly instance names (e.g. "Living Room TV"). */
  friendlyNames: string[]
}

/** Service types browsed each sweep. Covers the bulk of consumer/prosumer LAN devices. */
export const MDNS_TYPES = [
  'http', 'https', 'workstation', 'smb', 'afpovertcp', 'ssh', 'sftp-ssh', 'nfs', 'adisk',
  'airplay', 'raop', 'companion-link', 'homekit', 'hap', 'googlecast', 'spotify-connect',
  'sonos', 'ipp', 'ipps', 'printer', 'pdl-datastream', 'scanner', 'uscan', 'amzn-wplay',
  'androidtvremote2', 'matter', 'matterc', 'hue', 'mqtt', 'esphomelib', 'daap', 'rdlink',
  'nvstream', 'plexmediasvr', 'home-assistant', 'octoprint', 'elg', 'xbox', 'apple-mobdev2'
]

const MODEL_KEYS = ['model', 'md', 'ty', 'usb_mdl', 'product', 'am', 'mdl', 'modelname']

type Txt = Record<string, unknown>

/** Pull model / friendly-name hints out of a TXT record. Pure. */
export function extractTxtHints(txt: Txt | undefined): { models: string[]; friendly: string[] } {
  const models: string[] = []
  const friendly: string[] = []
  if (!txt || typeof txt !== 'object') return { models, friendly }
  for (const [k, v] of Object.entries(txt)) {
    const key = k.toLowerCase()
    const val = typeof v === 'string' ? v : Buffer.isBuffer(v) ? v.toString('utf8') : null
    if (!val) continue
    const clean = val.replace(/[()]/g, '').trim().slice(0, 80)
    if (!clean) continue
    if (MODEL_KEYS.includes(key)) models.push(clean)
    if (key === 'fn') friendly.push(clean)
  }
  return { models, friendly }
}

export function cleanMdnsHost(host: string | undefined | null): string | null {
  if (!host) return null
  const h = host.replace(/\.$/, '').replace(/\.local$/i, '').trim()
  return h.length > 0 ? h.slice(0, 64) : null
}

interface BrowserService {
  name?: string
  host?: string
  addresses?: string[]
  txt?: Txt
}

/** Browse MDNS_TYPES for `windowMs`; aggregate per IPv4 address. Never throws. */
export async function mdnsScan(windowMs = 2500): Promise<Map<string, MdnsInfo>> {
  const byIp = new Map<string, MdnsInfo>()
  type BonjourLike = { find: (o: { type: string }, cb: (s: BrowserService) => void) => { stop: () => void }; destroy: () => void }
  let bonjour: BonjourLike
  try {
    const { Bonjour } = requireCjs('bonjour-service') as typeof import('bonjour-service')
    bonjour = new Bonjour({}, () => {
      /* socket errors (e.g. port 5353 unavailable) are non-fatal */
    }) as unknown as BonjourLike
  } catch {
    return byIp
  }
  const browsers: Array<{ stop: () => void }> = []
  try {
    for (const type of MDNS_TYPES) {
      browsers.push(
        bonjour.find({ type }, (svc) => {
          const svcType = `_${type}._tcp`
          const { models, friendly } = extractTxtHints(svc.txt)
          for (const ip of svc.addresses ?? []) {
            if (!isIPv4(ip)) continue
            const cur = byIp.get(ip) ?? { hostname: null, services: [], models: [], friendlyNames: [] }
            if (!cur.services.includes(svcType)) cur.services.push(svcType)
            if (!cur.hostname) cur.hostname = cleanMdnsHost(svc.host)
            for (const m of models) if (!cur.models.includes(m)) cur.models.push(m)
            for (const f of friendly) if (!cur.friendlyNames.includes(f)) cur.friendlyNames.push(f)
            const inst = svc.name?.trim()
            if (inst && type !== 'workstation' && !cur.friendlyNames.includes(inst) && cur.friendlyNames.length < 4) {
              cur.friendlyNames.push(inst.slice(0, 64))
            }
            byIp.set(ip, cur)
          }
        })
      )
    }
    await new Promise((r) => setTimeout(r, windowMs))
  } catch {
    // fall through with whatever was collected
  } finally {
    for (const b of browsers) {
      try {
        b.stop()
      } catch {
        // ignore
      }
    }
    try {
      bonjour.destroy()
    } catch {
      // ignore
    }
  }
  return byIp
}
