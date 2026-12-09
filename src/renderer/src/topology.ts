import type { Device, NetworkEdge, NetworkNode, NodeState, TopologyGraph } from '@shared/types'

const round = (n: number): number => Math.round(n * 10) / 10
export const WAN_ID = 'wan'
export const MAX_TOPOLOGY_HOSTS = 40
const RINGS = [{ r: 22, cap: 8 }, { r: 34, cap: 14 }, { r: 45, cap: 18 }]

export function nodeState(d: Pick<Device, 'worstSeverity'>): NodeState {
  if (d.worstSeverity === 'Critical' || d.worstSeverity === 'High') return 'red'
  if (d.worstSeverity === 'Medium') return 'warn'
  return 'ok'
}

/** 0–100 (100 = worst): inverse security score when scanned, else a small penalty for untrusted devices. */
export function nodeRisk(d: Pick<Device, 'securityScore' | 'trusted' | 'isSelf'>): number {
  if (d.securityScore !== null) return 100 - d.securityScore
  return d.trusted || d.isSelf ? 0 : 15
}

const ipNum = (ip: string) => ip.split('.').reduce((n, o) => n * 256 + (Number(o) || 0), 0)

/**
 * Gateway-centred multi-ring layout with an Internet (WAN) node above the gateway. Pure & deterministic.
 * Coordinates are percentages of the map box.
 */
export function buildTopology(devices: Device[]): TopologyGraph & { hidden: number } {
  if (devices.length === 0) return { nodes: [], edges: [], hidden: 0 }
  const gateway = devices.find((d) => d.isGateway) ?? null
  const center = gateway ?? devices.find((d) => d.isSelf) ?? null
  const rest = devices
    .filter((d) => d !== center)
    .sort((a, b) => Number(b.online) - Number(a.online) || nodeRisk(b) - nodeRisk(a) || ipNum(a.ip) - ipNum(b.ip))
  const shown = rest.slice(0, MAX_TOPOLOGY_HOSTS).sort((a, b) => ipNum(a.ip) - ipNum(b.ip))

  const nodes: NetworkNode[] = []
  const edges: NetworkEdge[] = []
  const node = (d: Device, x: number, y: number, kind: NetworkNode['kind']): NetworkNode => ({
    id: d.mac, x: round(x), y: round(y), label: d.name, ico: d.isSelf ? 'shield' : d.ico, state: nodeState(d), meta: d.ip, risk: nodeRisk(d), kind
  })

  if (center) {
    nodes.push(node(center, 50, 54, center.isGateway ? 'gateway' : 'self'))
    if (center.isGateway) {
      nodes.push({ id: WAN_ID, x: 50, y: 8, label: 'Internet', ico: 'globe', state: 'blue', meta: 'WAN uplink', risk: 0, kind: 'wan' })
      edges.push([center.mac, WAN_ID])
    }
  }

  // distribute over rings, filling inner rings first
  let placed = 0
  for (const ring of RINGS) {
    const slice = shown.slice(placed, placed + ring.cap)
    if (slice.length === 0) break
    const offset = ring.r === RINGS[1]!.r ? Math.PI / slice.length : 0
    slice.forEach((d, i) => {
      // start at the top-right so the WAN link above the gateway stays clear
      const a = -Math.PI / 2 + ((i + 0.5) / slice.length) * 2 * Math.PI + offset
      nodes.push(node(d, 50 + Math.cos(a) * ring.r, 54 + Math.sin(a) * ring.r * 0.92, d.isSelf ? 'self' : 'host'))
      if (center) edges.push([d.mac, center.mac])
    })
    placed += slice.length
  }
  return { nodes, edges, hidden: rest.length - shown.length }
}

/** Edge keys on the path from `id` up to the WAN (for Path mode). */
export function pathEdges(graph: TopologyGraph, id: string | null): Set<string> {
  const out = new Set<string>()
  if (!id) return out
  let cur = id
  for (let guard = 0; guard < 4; guard++) {
    const e = graph.edges.find(([a]) => a === cur)
    if (!e) break
    out.add(`${e[0]}>${e[1]}`)
    cur = e[1]
  }
  return out
}
