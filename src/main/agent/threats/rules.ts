// Pure threat rules: (before, after) → candidate events + fingerprints to auto-resolve.
import type { Finding, Host, Severity, ThreatRule } from '@shared/types'
import { SEVERITY_RANK } from '@shared/types'
import type { SweepContext } from '../network/sweep'
import type { NetworkMemory } from '../network/registry'
import type { NewPort, ScanReport } from '../scan/scanner'
import { STATIONARY_CLASSES, zoneFor } from '../identify/labels'
import { PORT_RISKS, WELL_KNOWN } from '../scan/ports'
import { inSubnet, isPrivateIPv4 } from '../util/ip'

export interface EventCandidate {
  rule: ThreatRule
  fingerprint: string
  sev: Severity
  source: string
  title: string
  desc: string
  region: string
  hostMac: string | null
  /** Informational events are recorded already resolved (they never count as open). */
  informational?: boolean
}

export interface RuleOutput {
  candidates: EventCandidate[]
  /** Fingerprints whose open/acknowledged events should now be resolved. */
  resolve: string[]
}

export function displayName(h: Pick<Host, 'customName' | 'hostname' | 'vendor' | 'ip' | 'model'>): string {
  return h.customName || h.hostname || h.model || (h.vendor ? `${h.vendor} ·${h.ip.split('.').pop()}` : h.ip)
}

export interface SweepEvalInput {
  ctx: SweepContext
  /** Registry entry for ctx.networkId before this sweep; null = never seen this network. */
  known: NetworkMemory | null
  /** networkId of the previous sweep (null on first run). */
  lastNetworkId: string | null
  prevHosts: Host[]
  hosts: Host[]
  transitions: Array<{ mac: string; online: boolean }>
  multiIp: Map<string, string[]>
  /** MACs with a live ARP_CONFLICT event (so only those can be auto-resolved). */
  liveArpConflicts?: string[]
}

export function evaluateSweep(i: SweepEvalInput): RuleOutput {
  const { ctx } = i
  const out: RuleOutput = { candidates: [], resolve: [] }
  const push = (c: EventCandidate) => out.candidates.push(c)
  const where = ctx.ssid ? `“${ctx.ssid}” (${ctx.cidr})` : ctx.cidr
  const byMac = new Map(i.hosts.map((h) => [h.mac, h]))

  // --- network identity
  if (!i.known) {
    const n = i.hosts.filter((h) => h.networkId === ctx.networkId && h.online).length
    push({
      rule: 'BASELINE', fingerprint: `BASELINE|${ctx.networkId}`, sev: 'Low', source: ctx.gatewayIp ?? ctx.cidr,
      title: 'Network baseline established',
      desc: `First sweep of ${where}: ${n} device${n === 1 ? '' : 's'} recorded as the baseline. Devices that join later will raise "New device" alerts.`,
      region: 'Gateway', hostMac: null, informational: true
    })
    return out // everything on a brand-new network is baseline, not "new"
  }
  if (i.lastNetworkId !== null && i.lastNetworkId !== ctx.networkId) {
    push({
      rule: 'NETWORK_CHANGE', fingerprint: `NETWORK_CHANGE|${ctx.networkId}`, sev: 'Low', source: ctx.gatewayIp ?? ctx.cidr,
      title: 'Switched to a known network', desc: `Now monitoring ${where}. Devices from the previous network are marked offline without alerts.`,
      region: 'Gateway', hostMac: null, informational: true
    })
  }

  // --- gateway integrity
  if (ctx.gatewayIp && i.known.gatewayIp && ctx.gatewayIp !== i.known.gatewayIp) {
    push({
      rule: 'GATEWAY_CHANGE', fingerprint: `GATEWAY_CHANGE|${ctx.networkId}|${ctx.gatewayIp}`, sev: 'High', source: ctx.gatewayIp,
      title: 'Default gateway address changed',
      desc: `The default route moved from ${i.known.gatewayIp} to ${ctx.gatewayIp}. Expected after router reconfiguration; otherwise a rogue DHCP server may be redirecting traffic.`,
      region: 'Gateway', hostMac: ctx.gatewayMac
    })
  }
  if (ctx.gatewayMac && i.known.gatewayMac && ctx.gatewayMac !== i.known.gatewayMac) {
    push({
      rule: 'GATEWAY_MAC_CHANGE', fingerprint: `GATEWAY_MAC_CHANGE|${ctx.networkId}|${ctx.gatewayMac}`, sev: 'Critical', source: ctx.gatewayIp ?? '—',
      title: 'Gateway hardware address changed',
      desc: `${ctx.gatewayIp} now resolves to ${ctx.gatewayMac} instead of ${i.known.gatewayMac}. If you did not replace the router, another device may be impersonating it (ARP spoofing / man-in-the-middle). Acknowledge to accept the new router.`,
      region: 'Gateway', hostMac: ctx.gatewayMac
    })
  }
  if (ctx.gatewayMac) {
    const ips = i.multiIp.get(ctx.gatewayMac)
    if (ips && ips.length > 1) {
      push({
        rule: 'GATEWAY_MAC_CHANGE', fingerprint: `GATEWAY_MAC_CHANGE|multi|${ctx.gatewayMac}`, sev: 'High', source: ctx.gatewayIp ?? '—',
        title: 'Gateway MAC answers for several IPs',
        desc: `${ctx.gatewayMac} claims ${ips.join(', ')}. Some routers do this legitimately (proxy ARP); it is also the signature of ARP spoofing.`,
        region: 'Gateway', hostMac: ctx.gatewayMac
      })
    }
  }

  // --- DNS integrity
  const known = [...i.known.dnsServers].sort()
  const now = [...ctx.dnsServers].sort()
  if (known.length && now.length && known.join(',') !== now.join(',')) {
    const added = now.filter((s) => !known.includes(s))
    const publicAdded = added.filter((s) => !isPrivateIPv4(s) && !inSubnet(s, ctx.cidr))
    push({
      rule: 'DNS_CHANGE', fingerprint: `DNS_CHANGE|${ctx.networkId}|${now.join(',')}`, sev: publicAdded.length ? 'High' : 'Medium',
      source: added[0] ?? now[0]!, title: 'DNS resolver changed',
      desc: `DNS servers changed from ${known.join(', ')} to ${now.join(', ')}. Unexpected DNS changes can redirect every lookup to an attacker; verify this matches your router or VPN settings.`,
      region: 'DNS', hostMac: null
    })
  }

  // --- DHCP integrity: a different server handing out leases is how rogue-DHCP attacks start
  if (i.known.dhcpServer && ctx.dhcpServer && i.known.dhcpServer !== ctx.dhcpServer) {
    push({
      rule: 'DHCP_SERVER_CHANGE', fingerprint: `DHCP_SERVER_CHANGE|${ctx.networkId}|${ctx.dhcpServer}`, sev: 'High', source: ctx.dhcpServer,
      title: 'DHCP server changed',
      desc: `This computer's address lease now comes from ${ctx.dhcpServer} instead of ${i.known.dhcpServer}. If you did not change routers or DHCP settings, ` +
        'another device may be answering DHCP to redirect traffic (rogue DHCP). Check which device owns that address.',
      region: 'Gateway', hostMac: i.hosts.find((h) => h.ip === ctx.dhcpServer && h.networkId === ctx.networkId)?.mac ?? null
    })
  }

  // --- ARP integrity: one MAC answering for another known device's address
  const prevByIp = new Map(i.prevHosts.filter((h) => h.networkId === ctx.networkId).map((h) => [h.ip, h]))
  const conflicted = new Set<string>()
  for (const [mac, ips] of i.multiIp) {
    if (mac === ctx.gatewayMac) continue // reported by the gateway rules above
    const claimer = byMac.get(mac)
    if (claimer?.isSelf || claimer?.deviceClass === 'router') continue // routers / mesh nodes proxy-ARP legitimately
    const victims = ips.map((ip) => prevByIp.get(ip)).filter((h): h is Host => !!h && h.mac !== mac)
    if (victims.length === 0) continue
    conflicted.add(mac)
    const who = claimer ? displayName(claimer) : mac
    push({
      rule: 'ARP_CONFLICT', fingerprint: `ARP_CONFLICT|${ctx.networkId}|${mac}`, sev: 'High', source: ips.join(', '),
      title: `${who} is answering for another device's address`,
      desc: `${mac} claims ${ips.join(', ')}, including ${victims.map((v) => `${v.ip} (${displayName(v)})`).join(', ')}. ` +
        'A device answering ARP for addresses it does not own is the signature of ARP spoofing (man-in-the-middle). Some repeaters do this legitimately.',
      region: claimer ? zoneFor(claimer.deviceClass, claimer.isGateway) : 'LAN', hostMac: mac
    })
  }
  for (const mac of i.liveArpConflicts ?? []) if (!conflicted.has(mac)) out.resolve.push(`ARP_CONFLICT|${ctx.networkId}|${mac}`)

  // --- devices
  const prevByMac = new Map(i.prevHosts.map((h) => [h.mac, h]))
  for (const h of i.hosts) {
    if (h.isSelf || h.networkId !== ctx.networkId) continue
    const prev = prevByMac.get(h.mac)
    if (!prev && h.online) {
      push({
        rule: 'NEW_DEVICE', fingerprint: `NEW_DEVICE|${h.mac}`, sev: h.isGateway ? 'High' : 'Medium', source: h.ip,
        title: 'New device joined the network',
        desc: `${displayName(h)} (${h.mac}${h.vendor ? `, ${h.vendor}` : h.privateMac ? ', randomized MAC' : ''}) appeared on ${where}. Acknowledge to mark it trusted.`,
        region: zoneFor(h.deviceClass, h.isGateway), hostMac: h.mac
      })
    }
    if (prev && prev.networkId === ctx.networkId && prev.ip !== h.ip && h.online && (STATIONARY_CLASSES.has(h.deviceClass) || h.isGateway)) {
      push({
        rule: 'IP_CHANGED', fingerprint: `IP_CHANGED|${h.mac}|${h.ip}`, sev: 'Low', source: h.ip,
        title: 'Device changed IP address', desc: `${displayName(h)} moved from ${prev.ip} to ${h.ip}. Consider a DHCP reservation for infrastructure devices.`,
        region: zoneFor(h.deviceClass, h.isGateway), hostMac: h.mac, informational: true
      })
    }
  }
  for (const t of i.transitions) {
    const h = byMac.get(t.mac)
    if (!h || h.isSelf) continue
    if (t.online) {
      out.resolve.push(`DEVICE_OFFLINE|${h.mac}`)
    } else if (STATIONARY_CLASSES.has(h.deviceClass) && !h.isGateway) {
      push({
        rule: 'DEVICE_OFFLINE', fingerprint: `DEVICE_OFFLINE|${h.mac}`, sev: h.deviceClass === 'camera' ? 'Medium' : 'Low', source: h.ip,
        title: h.deviceClass === 'camera' ? 'Camera went offline' : 'Always-on device went offline',
        desc: `${displayName(h)} stopped responding. This resolves automatically when it returns.`,
        region: zoneFor(h.deviceClass, h.isGateway), hostMac: h.mac
      })
    }
  }
  return out
}

function portSeverity(p: NewPort): Severity {
  return PORT_RISKS[p.port]?.severity ?? 'Low'
}

/** Scan results → events. Hosts scanned for the first time get one summary instead of N alerts. */
export function evaluateScan(report: ScanReport, hosts: Host[]): RuleOutput {
  const out: RuleOutput = { candidates: [], resolve: report.resolvedKeys.map((k) => `NEW_FINDING|${k}`) }
  const byMac = new Map(hosts.map((h) => [h.mac, h]))
  const region = (mac: string) => {
    const h = byMac.get(mac)
    return h ? zoneFor(h.deviceClass, h.isGateway) : 'LAN'
  }
  const name = (mac: string, ip: string) => {
    const h = byMac.get(mac)
    return h ? displayName(h) : ip
  }

  for (const p of report.newPorts) {
    const svc = p.service ?? WELL_KNOWN[p.port] ?? 'unknown service'
    out.candidates.push({
      rule: 'NEW_OPEN_PORT', fingerprint: `NEW_OPEN_PORT|${p.mac}|${p.port}`, sev: portSeverity(p), source: `${p.ip}:${p.port}`,
      title: `New open port ${p.port}/tcp`, desc: `${name(p.mac, p.ip)} started listening on ${p.port}/tcp (${svc}) since the previous scan.`,
      region: region(p.mac), hostMac: p.mac
    })
  }

  const fresh = report.newFindings.filter((f) => !report.firstScanMacs.has(f.mac))
  for (const f of fresh) {
    out.candidates.push({
      rule: 'NEW_FINDING', fingerprint: `NEW_FINDING|${f.key}`, sev: f.severity, source: f.port ? `${f.ip}:${f.port}` : f.ip,
      title: f.category === 'cve' ? `${f.id}: ${f.title}` : f.title, desc: `${f.system}: ${f.evidence}`,
      region: region(f.mac), hostMac: f.mac
    })
  }

  const byHost = new Map<string, Finding[]>()
  for (const o of report.scanned) byHost.set(o.scan.mac, o.findings)
  for (const mac of report.firstScanMacs) {
    const fs = byHost.get(mac) ?? []
    if (fs.length === 0) continue
    const worst = fs.reduce<Severity>((w, f) => (SEVERITY_RANK[f.severity] > SEVERITY_RANK[w] ? f.severity : w), 'Low')
    const ip = fs[0]!.ip
    out.candidates.push({
      rule: 'HOST_FINDINGS', fingerprint: `HOST_FINDINGS|${mac}`, sev: worst, source: ip,
      title: `${fs.length} issue${fs.length === 1 ? '' : 's'} found on ${name(mac, ip)}`,
      desc: fs.slice(0, 4).map((f) => f.title).join(' · ') + (fs.length > 4 ? ` · +${fs.length - 4} more` : ''),
      region: region(mac), hostMac: mac
    })
  }
  for (const o of report.scanned) if (o.findings.length === 0) out.resolve.push(`HOST_FINDINGS|${o.scan.mac}`)
  return out
}
