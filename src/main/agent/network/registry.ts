// Remembers every network this machine has joined, so switching networks never looks like
// "20 new devices appeared" and a changed gateway MAC on a known network is detectable.
import type { SweepContext } from './sweep'
import { networkSignature } from './sweep'

export interface NetworkMemory {
  networkId: string
  ssid: string | null
  cidr: string
  gatewayIp: string | null
  gatewayMac: string | null
  dnsServers: string[]
  /** Last DHCP server seen on this network (absent in registries saved by 1.0). */
  dhcpServer?: string | null
  baselineAt: number
  lastSeen: number
}

export interface NetworkRegistry {
  bySignature: Record<string, string>
  networks: Record<string, NetworkMemory>
  current: string | null
}

export const EMPTY_REGISTRY = (): NetworkRegistry => ({ bySignature: {}, networks: {}, current: null })

/** Pure: which networkId does this (signature, gateway MAC) belong to? */
export function resolveNetworkId(reg: NetworkRegistry, signature: string, gatewayMac: string | null, cidr?: string): string {
  const bySig = reg.bySignature[signature]
  if (bySig) return bySig
  if (gatewayMac) {
    // same router, re-addressed subnet or renamed SSID
    const same = Object.values(reg.networks).find((n) => n.gatewayMac === gatewayMac)
    if (same) return same.networkId
    return gatewayMac
  }
  return signature || `${cidr ?? '?'}`
}

/** Pure: registry after observing `ctx` at `now`. */
export function observeNetwork(reg: NetworkRegistry, ctx: SweepContext, now: number): NetworkRegistry {
  const prev = reg.networks[ctx.networkId]
  return {
    bySignature: { ...reg.bySignature, [networkSignature(ctx)]: ctx.networkId },
    networks: {
      ...reg.networks,
      [ctx.networkId]: {
        networkId: ctx.networkId,
        ssid: ctx.ssid,
        cidr: ctx.cidr,
        gatewayIp: ctx.gatewayIp,
        // keep the first-seen gateway MAC: a change is surfaced as an alert, not silently adopted
        gatewayMac: prev?.gatewayMac ?? ctx.gatewayMac,
        dnsServers: ctx.dnsServers.length ? ctx.dnsServers : prev?.dnsServers ?? [],
        dhcpServer: ctx.dhcpServer ?? prev?.dhcpServer ?? null,
        baselineAt: prev?.baselineAt ?? now,
        lastSeen: now
      }
    },
    current: ctx.networkId
  }
}

/** Accept the current gateway MAC as legitimate (user acknowledged a router replacement). */
export function acceptGatewayMac(reg: NetworkRegistry, networkId: string, mac: string): NetworkRegistry {
  const n = reg.networks[networkId]
  if (!n) return reg
  return { ...reg, networks: { ...reg.networks, [networkId]: { ...n, gatewayMac: mac } } }
}

/** Accept the current DNS servers as legitimate. */
export function acceptDns(reg: NetworkRegistry, networkId: string, dns: string[]): NetworkRegistry {
  const n = reg.networks[networkId]
  if (!n) return reg
  return { ...reg, networks: { ...reg.networks, [networkId]: { ...n, dnsServers: dns } } }
}
