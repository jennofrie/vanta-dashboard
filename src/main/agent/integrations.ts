// Opt-in alert delivery to endpoints the user controls: a generic webhook (optionally HMAC-signed)
// and ntfy. Pure payload builders; the agent injects the HTTP transport.
import { createHmac } from 'node:crypto'
import type { NetworkInfo, Severity, ThreatEvent } from '@shared/types'
import { SEVERITY_RANK } from '@shared/types'

export interface Delivery {
  url: string
  body: string
  headers: Record<string, string>
}

export function signBody(body: string, secret: string): string {
  return 'sha256=' + createHmac('sha256', secret).update(body).digest('hex')
}

export function webhookDelivery(url: string, secret: string, events: ThreatEvent[], network: NetworkInfo, version: string): Delivery {
  const body = JSON.stringify({
    source: 'vanta',
    version,
    sentAt: new Date().toISOString(),
    network: { cidr: network.cidr, ssid: network.ssid, gateway: network.gatewayIp },
    events: events.map((e) => ({ id: e.id, ts: new Date(e.ts).toISOString(), rule: e.rule, severity: e.sev, title: e.title, description: e.desc, source: e.source, zone: e.region, hostMac: e.hostMac }))
  })
  const headers: Record<string, string> = { 'Content-Type': 'application/json', 'User-Agent': `VANTA/${version}` }
  if (secret) headers['X-Vanta-Signature'] = signBody(body, secret)
  return { url, body, headers }
}

const NTFY_PRIORITY: Record<Severity, string> = { Critical: 'urgent', High: 'high', Medium: 'default', Low: 'low' }

/** ntfy (https://ntfy.sh or self-hosted): one message per batch, worst event first. */
export function ntfyDelivery(url: string, events: ThreatEvent[]): Delivery {
  const sorted = [...events].sort((a, b) => SEVERITY_RANK[b.sev] - SEVERITY_RANK[a.sev])
  const top = sorted[0]!
  const more = events.length - 1
  // Header values must be ASCII; strip anything else.
  const ascii = (s: string) => s.replace(/[^\x20-\x7e]/g, '').slice(0, 200)
  return {
    url,
    body: `${top.desc}${more > 0 ? `\n+${more} more alert${more === 1 ? '' : 's'}` : ''}`.slice(0, 2000),
    headers: { Title: ascii(`VANTA ${top.sev}: ${top.title}`), Priority: NTFY_PRIORITY[top.sev], Tags: top.sev === 'Critical' || top.sev === 'High' ? 'rotating_light' : 'warning', 'Content-Type': 'text/plain; charset=utf-8' }
  }
}

/** Events worth forwarding at the given threshold (open ones only). */
export function forwardable(events: ThreatEvent[], minSeverity: Severity): ThreatEvent[] {
  return events.filter((e) => e.status === 'open' && SEVERITY_RANK[e.sev] >= SEVERITY_RANK[minSeverity])
}
