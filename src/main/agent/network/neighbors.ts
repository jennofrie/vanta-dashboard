import { execFile } from 'node:child_process'
import { readFile } from 'node:fs/promises'
import { promisify } from 'node:util'
import { inSubnet, isIPv4, isUnicastMac, normalizeMac } from '../util/ip'

const execFileAsync = promisify(execFile)

export type NeighborState = 'reachable' | 'stale' | 'unknown'

export interface Neighbor {
  ip: string
  mac: string
  iface: string | null
  /** Linux iproute2 only: REACHABLE means an ARP reply was confirmed moments ago. */
  state: NeighborState
}

/**
 * Linux iproute2 `ip -4 neigh show`:
 *   192.168.1.1 dev wlan0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
 *   192.168.1.9 dev wlan0  FAILED
 */
export function parseIpNeigh(text: string): Neighbor[] {
  const out: Neighbor[] = []
  for (const line of text.split('\n')) {
    const m = line.trim().match(/^(\d+\.\d+\.\d+\.\d+)\s+dev\s+(\S+)\s+lladdr\s+(\S+)(?:\s+router)?\s+([A-Z]+)/)
    if (!m) continue
    const mac = normalizeMac(m[3]!)
    const st = m[4]!
    if (!mac || st === 'FAILED' || st === 'INCOMPLETE') continue
    out.push({ ip: m[1]!, mac, iface: m[2]!, state: st === 'REACHABLE' ? 'reachable' : st === 'PERMANENT' || st === 'NOARP' ? 'unknown' : 'stale' })
  }
  return out
}

/**
 * Linux `/proc/net/arp`:
 *   IP address  HW type  Flags  HW address         Mask  Device
 *   192.168.1.1 0x1      0x2    aa:bb:cc:dd:ee:ff  *     eth0
 * Flags bit 0x2 (ATF_COM) = completed entry.
 */
export function parseProcNetArp(text: string): Neighbor[] {
  const out: Neighbor[] = []
  for (const line of text.split('\n').slice(1)) {
    const cols = line.trim().split(/\s+/)
    if (cols.length < 6) continue
    const [ip, , flags, hw, , dev] = cols as [string, string, string, string, string, string]
    if (!isIPv4(ip) || (parseInt(flags, 16) & 0x2) === 0) continue
    const mac = normalizeMac(hw)
    if (!mac) continue
    out.push({ ip, mac, iface: dev, state: 'unknown' })
  }
  return out
}

/**
 * macOS / BSD `arp -an`:
 *   ? (192.168.1.1) at 9c:4f:2:ee:11:1 on en0 ifscope [ethernet]
 *   ? (192.168.1.7) at (incomplete) on en0 ifscope [ethernet]
 */
export function parseArpBsd(text: string): Neighbor[] {
  const out: Neighbor[] = []
  for (const line of text.split('\n')) {
    const m = line.match(/\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:]+)(?:\s+on\s+(\S+))?/)
    if (!m) continue
    const mac = normalizeMac(m[2]!)
    if (!mac) continue
    out.push({ ip: m[1]!, mac, iface: m[3] ?? null, state: 'unknown' })
  }
  return out
}

/**
 * Windows `arp -a` (locale-independent: only data rows are matched):
 *   Interface: 192.168.1.23 --- 0xb
 *     Internet Address      Physical Address      Type
 *     192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic
 */
export function parseArpWindows(text: string): Neighbor[] {
  const out: Neighbor[] = []
  let iface: string | null = null
  for (const line of text.split(/\r?\n/)) {
    const head = line.match(/^\S.*?(\d+\.\d+\.\d+\.\d+)\s+---/)
    if (head) {
      iface = head[1]!
      continue
    }
    const m = line.match(/^\s+(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+\S+/)
    if (!m) continue
    const mac = normalizeMac(m[2]!)
    if (!mac) continue
    out.push({ ip: m[1]!, mac, iface, state: 'unknown' })
  }
  return out
}

/** Scope lock + sanity: only unicast entries inside the active subnet, one per IP. */
export function filterNeighbors(entries: Neighbor[], cidr: string): Neighbor[] {
  const byIp = new Map<string, Neighbor>()
  for (const n of entries) {
    if (!isUnicastMac(n.mac) || !inSubnet(n.ip, cidr)) continue
    const prev = byIp.get(n.ip)
    // prefer a confirmed-reachable entry if duplicates exist
    if (!prev || (prev.state !== 'reachable' && n.state === 'reachable')) byIp.set(n.ip, n)
  }
  return [...byIp.values()]
}

/** Read the OS neighbor (ARP) table. Never throws; returns [] when unavailable. */
export async function readNeighbors(platform: NodeJS.Platform = process.platform): Promise<Neighbor[]> {
  try {
    if (platform === 'linux') {
      try {
        const { stdout } = await execFileAsync('ip', ['-4', 'neigh', 'show'], { timeout: 4000 })
        const parsed = parseIpNeigh(stdout)
        if (parsed.length > 0) return parsed
      } catch {
        // iproute2 missing → fall through to procfs
      }
      return parseProcNetArp(await readFile('/proc/net/arp', 'utf8'))
    }
    if (platform === 'win32') {
      const { stdout } = await execFileAsync('arp', ['-a'], { timeout: 5000, windowsHide: true })
      return parseArpWindows(stdout)
    }
    const { stdout } = await execFileAsync('arp', ['-an'], { timeout: 5000 })
    return parseArpBsd(stdout)
  } catch {
    return []
  }
}
