import { promises as dnsp } from 'node:dns'
import { inSubnet } from '../util/ip'

/**
 * Reverse DNS is only queried when the resolver is on the LAN (e.g. the router's dnsmasq,
 * which knows DHCP hostnames). Sending PTR lookups for private addresses to a public resolver
 * would leak the LAN inventory, so that case is skipped entirely. The same holds for a *private*
 * resolver outside the LAN (a corporate VPN's DNS is a third party): only in-subnet resolvers qualify.
 */
export function pickLanResolver(dnsServers: string[], cidr: string): string | null {
  return dnsServers.find((s) => inSubnet(s, cidr)) ?? null
}

/** Clean a PTR name for display: drop trailing dot and common local suffixes. Pure. */
export function cleanPtrName(name: string): string | null {
  const n = name
    .replace(/\.$/, '')
    .replace(/\.(local|lan|home|localdomain|home\.arpa|internal|router|fritz\.box|domain)$/i, '')
    .trim()
  if (!n || /^\d+[-.]\d+[-.]\d+[-.]\d+/.test(n) || n.includes('in-addr')) return null
  return n.slice(0, 64)
}

export async function reverseDns(ips: string[], server: string, timeoutMs = 1500): Promise<Map<string, string>> {
  const out = new Map<string, string>()
  const resolver = new dnsp.Resolver({ timeout: timeoutMs, tries: 1 })
  try {
    resolver.setServers([server])
  } catch {
    return out
  }
  let i = 0
  const worker = async () => {
    while (i < ips.length) {
      const ip = ips[i++]!
      try {
        const names = await resolver.reverse(ip)
        const name = names.map(cleanPtrName).find((n): n is string => !!n)
        if (name) out.set(ip, name)
      } catch {
        // NXDOMAIN / timeout
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(16, ips.length) }, worker))
  return out
}
