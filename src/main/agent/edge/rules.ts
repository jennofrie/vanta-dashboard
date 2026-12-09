// Edge audit → threat events. Pure.
import type { EdgeState, Host } from '@shared/types'
import type { EventCandidate, RuleOutput } from '../threats/rules'
import { displayName } from '../threats/rules'
import { WELL_KNOWN } from '../scan/ports'

export const mappingFingerprint = (networkId: string, m: { protocol: string; externalPort: number; internalClient: string; internalPort: number }) =>
  `UPNP_MAPPING|${networkId}|${m.protocol}|${m.externalPort}|${m.internalClient}:${m.internalPort}`

/**
 * - First audit of a network: dangerous exposures alert; the rest are the baseline.
 * - Later audits: every new mapping alerts (malware and IoT open ports silently with UPnP).
 * - A mapping that disappears resolves its alert.
 * - A changed public address is informational; KEV advisories for the router model are Medium.
 */
export function evaluateEdge(prev: EdgeState | null, next: EdgeState, networkId: string, hosts: Host[]): RuleOutput {
  const out: RuleOutput = { candidates: [], resolve: [] }
  if (next.upnp === 'not-checked') return out
  const baseline = !prev || prev.checkedAt === null || prev.gatewayIp !== next.gatewayIp
  const before = new Set((prev?.mappings ?? []).map((m) => mappingFingerprint(networkId, m)))
  const now = new Set(next.mappings.map((m) => mappingFingerprint(networkId, m)))
  const byMac = new Map(hosts.map((h) => [h.mac, h]))

  for (const m of next.mappings) {
    const fp = mappingFingerprint(networkId, m)
    if (before.has(fp)) continue
    if (baseline && !m.risky) continue
    const h = m.internalMac ? byMac.get(m.internalMac) : undefined
    const who = h ? displayName(h) : m.device ?? m.internalClient
    const svc = WELL_KNOWN[m.internalPort] ?? 'service'
    const untrusted = !h || !h.trusted
    const c: EventCandidate = {
      rule: 'UPNP_MAPPING', fingerprint: fp,
      sev: m.risky ? 'High' : untrusted ? 'Medium' : 'Low',
      source: `${m.protocol} ${m.externalPort} → ${m.internalClient}:${m.internalPort}`,
      title: m.risky ? `Router exposes ${svc} on ${who} to the internet` : `Router opened port ${m.externalPort}/${m.protocol.toLowerCase()} to ${who}`,
      desc: `${m.description ? `"${m.description}" ` : ''}UPnP port mapping: internet ${m.protocol} ${m.externalPort} → ${m.internalClient}:${m.internalPort}` +
        `${m.remoteHost ? ` (only from ${m.remoteHost})` : ' from any internet host'}${m.leaseSec ? `, lease ${m.leaseSec}s` : ', permanent'}. ` +
        (m.risky ? 'This service is a common attack target when reachable from the internet. Remove the mapping in the router or disable UPnP on the device.' :
          'Applications and malware can open ports through UPnP without asking. Remove it if you do not recognise it.'),
      region: 'Gateway', hostMac: m.internalMac
    }
    out.candidates.push(c)
  }
  for (const fp of before) if (!now.has(fp)) out.resolve.push(fp)

  if (!baseline && prev?.externalIp && next.externalIp && prev.externalIp !== next.externalIp) {
    out.candidates.push({
      rule: 'WAN_IP_CHANGE', fingerprint: `WAN_IP_CHANGE|${networkId}|${next.externalIp}`, sev: 'Low', source: next.externalIp,
      title: 'Public IP address changed', desc: `Your router's internet address changed from ${prev.externalIp} to ${next.externalIp}. Usually your ISP renewing the lease.`,
      region: 'Gateway', hostMac: null, informational: true
    })
  }

  const model = [next.router?.manufacturer, next.router?.modelName, next.router?.modelNumber].filter(Boolean).join(' ')
  if (next.advisories.length > 0) {
    const ransomware = next.advisories.some((a) => a.ransomware)
    out.candidates.push({
      rule: 'ROUTER_ADVISORY', fingerprint: `ROUTER_ADVISORY|${networkId}|${next.advisories.map((a) => a.cve).sort().join(',')}`,
      sev: ransomware ? 'High' : 'Medium', source: next.gatewayIp ?? 'router',
      title: `Actively exploited vulnerabilities affect your router model`,
      desc: `${next.advisories.length} entr${next.advisories.length === 1 ? 'y' : 'ies'} in CISA's Known Exploited Vulnerabilities catalog match ${model || 'your router'}: ` +
        `${next.advisories.slice(0, 4).map((a) => a.cve).join(', ')}${next.advisories.length > 4 ? '…' : ''}. Check the vendor's advisories and update the firmware.`,
      region: 'Gateway', hostMac: null
    })
  } else if (prev && prev.advisories.length > 0) {
    out.resolve.push(`ROUTER_ADVISORY|${networkId}|${prev.advisories.map((a) => a.cve).sort().join(',')}`)
  }
  return out
}
