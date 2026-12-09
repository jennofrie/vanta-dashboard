// LAN tripwires: decoy listeners on this computer. Nothing legitimate connects to them, so any
// connection from the LAN is a high-confidence sign that a device is probing the network.
import type { CanaryHit, Host } from '@shared/types'
import type { EventCandidate } from '../threats/rules'
import { displayName } from '../threats/rules'
import { zoneFor } from '../identify/labels'

export interface CanaryHandle {
  listening: number[]
  failed: Array<{ port: number; reason: string }>
  close(): Promise<void>
}

export interface CanaryDeps {
  /** Bind decoy listeners on `ip` and report each inbound connection. */
  listen(ip: string, ports: number[], onHit: (remoteIp: string, port: number) => void): Promise<CanaryHandle>
}

/** Distinct ports from one source inside this window = a port scan. */
export const SCAN_WINDOW_MS = 60_000
export const SCAN_PORTS = 3
export const MAX_HITS = 50

const sourceKey = (h: Pick<CanaryHit, 'mac' | 'ip'>) => h.mac ?? h.ip

/**
 * One connection → events. The first touch from a source raises CANARY_TOUCH (High);
 * SCAN_PORTS distinct ports within SCAN_WINDOW_MS raise CANARY_SCAN (Critical). Pure.
 */
export function evaluateCanaryHit(hit: CanaryHit, recent: CanaryHit[], networkId: string, host: Host | null): EventCandidate[] {
  const who = host ? displayName(host) : hit.ip
  const region = host ? zoneFor(host.deviceClass, host.isGateway) : 'LAN'
  const key = sourceKey(hit)
  const ports = new Set(recent.filter((h) => sourceKey(h) === key && hit.ts - h.ts <= SCAN_WINDOW_MS).map((h) => h.port))
  ports.add(hit.port)
  const out: EventCandidate[] = [{
    rule: 'CANARY_TOUCH', fingerprint: `CANARY_TOUCH|${networkId}|${key}`, sev: 'High', source: `${hit.ip} → :${hit.port}`,
    title: `${who} connected to a tripwire`,
    desc: `${who} (${hit.ip}${host?.vendor ? `, ${host.vendor}` : ''}) opened a connection to decoy port ${hit.port} on this computer. ` +
      'No legitimate service listens there, so the device is scanning or probing your network. Investigate it, or add it to the tripwire ignore list if it is a monitoring tool you run.',
    region, hostMac: host?.mac ?? null
  }]
  if (ports.size >= SCAN_PORTS) {
    out.push({
      rule: 'CANARY_SCAN', fingerprint: `CANARY_SCAN|${networkId}|${key}`, sev: 'Critical', source: hit.ip,
      title: `${who} is port-scanning your network`,
      desc: `${who} touched ${ports.size} decoy ports (${[...ports].sort((a, b) => a - b).join(', ')}) within a minute — the pattern of an automated scan. ` +
        'If you did not start a scan from this device, disconnect it and check it for malware.',
      region, hostMac: host?.mac ?? null
    })
  }
  return out
}

/** Keep the most recent hits, newest first. */
export function pushHit(hits: CanaryHit[], hit: CanaryHit): CanaryHit[] {
  return [hit, ...hits].slice(0, MAX_HITS)
}
