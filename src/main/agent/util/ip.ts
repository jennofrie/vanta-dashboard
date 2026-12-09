// Pure IPv4 / MAC helpers. These enforce VANTA's scope lock, so they are exhaustively tested.

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/

export function isIPv4(ip: string): boolean {
  return IPV4.test(ip)
}

export function ipToInt(ip: string): number {
  if (!isIPv4(ip)) throw new Error(`invalid IPv4: ${ip}`)
  return ip.split('.').reduce((acc, o) => ((acc << 8) | Number(o)) >>> 0, 0)
}

export function intToIp(n: number): string {
  return [24, 16, 8, 0].map((s) => (n >>> s) & 0xff).join('.')
}

export function prefixFromNetmask(netmask: string): number {
  const n = ipToInt(netmask)
  // must be contiguous ones followed by zeros
  const inv = ~n >>> 0
  if ((inv & (inv + 1)) !== 0) throw new Error(`non-contiguous netmask: ${netmask}`)
  let bits = 0
  for (let i = 31; i >= 0; i--) if ((n >>> i) & 1) bits++
  return bits
}

export interface Cidr {
  network: number
  prefix: number
}

export function parseCidr(cidr: string): Cidr {
  const [base, p] = cidr.split('/')
  const prefix = Number(p)
  if (!base || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) throw new Error(`invalid CIDR: ${cidr}`)
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0
  return { network: (ipToInt(base) & mask) >>> 0, prefix }
}

export function formatCidr(c: Cidr): string {
  return `${intToIp(c.network)}/${c.prefix}`
}

/** Compute the network CIDR (e.g. "10.0.0.0/24") from an IPv4 + dotted netmask. */
export function deriveSubnet(ip: string, netmask: string): string {
  const prefix = prefixFromNetmask(netmask)
  return formatCidr(parseCidr(`${ip}/${prefix}`))
}

export function inSubnet(ip: string, cidr: string | Cidr): boolean {
  if (!isIPv4(ip)) return false
  const c = typeof cidr === 'string' ? parseCidr(cidr) : cidr
  const mask = c.prefix === 0 ? 0 : (0xffffffff << (32 - c.prefix)) >>> 0
  return ((ipToInt(ip) & mask) >>> 0) === c.network
}

/** Max addresses a sweep may cover. Bigger subnets are narrowed around our own IP. */
export const MAX_SCOPE = 1024

/**
 * The scope-locked target list: usable host addresses of `cidr`, excluding the network,
 * broadcast and our own address. Subnets larger than MAX_SCOPE are narrowed to the /22
 * that contains `selfIp`. /31 and /32 yield nothing sweepable.
 */
export function scopeTargets(cidr: string, selfIp: string): { cidr: string; targets: string[] } {
  let c = parseCidr(cidr)
  const size = 2 ** (32 - c.prefix)
  if (size > MAX_SCOPE) {
    c = parseCidr(`${selfIp}/22`)
  }
  if (c.prefix >= 31) return { cidr: formatCidr(c), targets: [] }
  const total = 2 ** (32 - c.prefix)
  const self = isIPv4(selfIp) ? ipToInt(selfIp) : -1
  const targets: string[] = []
  for (let i = 1; i < total - 1; i++) {
    const n = (c.network + i) >>> 0
    if (n !== self) targets.push(intToIp(n))
  }
  return { cidr: formatCidr(c), targets }
}

/** RFC1918 / link-local / CGNAT — i.e. not routable on the public internet. */
export function isPrivateIPv4(ip: string): boolean {
  if (!isIPv4(ip)) return false
  const [a, b] = ip.split('.').map(Number) as [number, number]
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
    (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127) || a === 127
}

// ---------------------------------------------------------------------------
// MAC addresses
// ---------------------------------------------------------------------------

/** Normalize "a:b:c:d:e:f", "AA-BB-..", "aabb.ccdd.eeff" → "AA:BB:CC:DD:EE:FF". Null if invalid. */
export function normalizeMac(raw: string): string | null {
  const s = raw.trim()
  let parts: string[]
  if (/^[0-9a-f]{1,2}([:-][0-9a-f]{1,2}){5}$/i.test(s)) {
    parts = s.split(/[:-]/)
  } else if (/^[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}$/i.test(s)) {
    const hex = s.replace(/\./g, '')
    parts = hex.match(/../g) ?? []
  } else if (/^[0-9a-f]{12}$/i.test(s)) {
    parts = s.match(/../g) ?? []
  } else {
    return null
  }
  return parts.map((p) => p.padStart(2, '0').toUpperCase()).join(':')
}

function firstOctet(mac: string): number {
  return parseInt(mac.slice(0, 2), 16)
}

/** True for a real unicast station MAC (not broadcast/multicast/all-zero). Expects normalized form. */
export function isUnicastMac(mac: string): boolean {
  if (mac === '00:00:00:00:00:00' || mac === 'FF:FF:FF:FF:FF:FF') return false
  return (firstOctet(mac) & 0x01) === 0
}

/** Locally-administered bit set → randomized "private Wi-Fi address" (iOS/Android/Windows). */
export function isPrivateMac(mac: string): boolean {
  return (firstOctet(mac) & 0x02) !== 0
}
