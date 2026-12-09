import type { Device, Finding, Host, HostScan } from '@shared/types'
import { labelsFor } from './identify/labels'
import { reachabilityScore } from './network/liveness'
import { displayName } from './threats/rules'
import { hostSecurityScore, worstSeverity } from './scan/findings'

/** Host (agent record) + latest scan + active findings + uptime → UI Device. */
export function hostToDevice(h: Host, scan: HostScan | undefined, findings: Finding[], uptime24h: number | null): Device {
  const { ico, type, role } = labelsFor(h.deviceClass, h.isGateway)
  const mine = findings.filter((f) => f.mac === h.mac)
  return {
    name: displayName(h),
    type: h.isSelf ? 'This device' : type,
    ico,
    mac: h.mac,
    ip: h.ip,
    online: h.online,
    signal: reachabilityScore(h.online, h.latencyMs),
    role: h.isSelf ? 'VANTA host' : role,
    vendor: h.vendor ?? undefined,
    deviceClass: h.deviceClass,
    hostname: h.hostname,
    customName: h.customName,
    privateMac: h.privateMac,
    model: h.model,
    os: h.os,
    classConfidence: h.classConfidence,
    classEvidence: h.classEvidence,
    services: h.services,
    latencyMs: h.latencyMs,
    firstSeen: h.firstSeen,
    lastSeen: h.lastSeen,
    trusted: h.trusted,
    notes: h.notes,
    isGateway: h.isGateway,
    isSelf: h.isSelf,
    uptime24h,
    securityScore: scan ? hostSecurityScore(mine) : null,
    worstSeverity: worstSeverity(mine),
    openFindings: mine.length
  }
}

/** Devices for the current network first (gateway, self, then by IP), other networks after. */
export function sortDevices(devs: Device[], hostsByMac: Map<string, Host>, networkId: string | null): Device[] {
  const ipNum = (ip: string) => ip.split('.').reduce((n, o) => n * 256 + (Number(o) || 0), 0)
  const rank = (d: Device) => {
    const h = hostsByMac.get(d.mac)
    const here = !networkId || h?.networkId === networkId
    return (here ? 0 : 100) + (d.isGateway ? 0 : d.isSelf ? 1 : 2)
  }
  return [...devs].sort((a, b) => rank(a) - rank(b) || ipNum(a.ip) - ipNum(b.ip))
}
