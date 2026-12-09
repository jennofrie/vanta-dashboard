// UPnP Internet Gateway Device: read-only parsing and SOAP helpers. Pure (no I/O).
// Only these actions are ever sent: GetExternalIPAddress and GetGenericPortMappingEntry.
// AddPortMapping / DeletePortMapping are never constructed.
import type { RouterIdentity } from '@shared/types'

export interface IgdService {
  serviceType: string
  controlUrl: string
}

const WAN_SERVICE = /^urn:schemas-upnp-org:service:WAN(IP|PPP)Connection:\d$/

const ENTITIES: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" }

export function decodeXml(s: string): string {
  return s
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&(#x?[0-9a-f]+|\w+);/gi, (m, e: string) => {
      if (e[0] === '#') {
        const code = e[1]?.toLowerCase() === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10)
        return Number.isFinite(code) && code > 0 && code < 0x110000 ? String.fromCodePoint(code) : m
      }
      return ENTITIES[e.toLowerCase()] ?? m
    })
    .trim()
}

function tag(xml: string, name: string): string | null {
  const m = xml.match(new RegExp(`<(?:\\w+:)?${name}(?:\\s[^>]*)?>([\\s\\S]*?)</(?:\\w+:)?${name}>`, 'i'))
  if (!m) return null
  const v = decodeXml(m[1]!)
  return v.length > 0 ? v.slice(0, 200) : null
}

/** WANIPConnection / WANPPPConnection services anywhere in the device tree, with absolute control URLs. */
export function parseIgdServices(xml: string, descriptionUrl: string): IgdService[] {
  const out: IgdService[] = []
  const base = tag(xml, 'URLBase') ?? descriptionUrl
  for (const m of xml.matchAll(/<(?:\w+:)?service>([\s\S]*?)<\/(?:\w+:)?service>/gi)) {
    const block = m[1]!
    const serviceType = tag(block, 'serviceType')
    const control = tag(block, 'controlURL')
    if (!serviceType || !control || !WAN_SERVICE.test(serviceType)) continue
    try {
      out.push({ serviceType, controlUrl: new URL(control, base).toString() })
    } catch {
      // malformed URL
    }
  }
  // Prefer IP over PPP, newer versions first.
  return out.sort((a, b) => (a.serviceType.includes('WANIP') === b.serviceType.includes('WANIP') ? b.serviceType.localeCompare(a.serviceType) : a.serviceType.includes('WANIP') ? -1 : 1))
}

/** Root device identity from a description document. */
export function parseRouterIdentity(xml: string): RouterIdentity | null {
  const dev = xml.match(/<(?:\w+:)?device>([\s\S]*)<\/(?:\w+:)?device>/i)
  if (!dev) return null
  const root = dev[1]!.replace(/<(?:\w+:)?deviceList>[\s\S]*<\/(?:\w+:)?deviceList>/i, '')
  return {
    friendlyName: tag(root, 'friendlyName'),
    manufacturer: tag(root, 'manufacturer'),
    modelName: tag(root, 'modelName'),
    modelNumber: tag(root, 'modelNumber')
  }
}

function escapeXml(s: string): string {
  return s.replace(/[<>&'"]/g, (c) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', "'": '&apos;', '"': '&quot;' })[c]!)
}

export type ReadAction = 'GetExternalIPAddress' | 'GetGenericPortMappingEntry'

/** SOAP envelope for a read-only action. */
export function soapEnvelope(action: ReadAction, serviceType: string, args: Record<string, string | number> = {}): string {
  const body = Object.entries(args).map(([k, v]) => `<${k}>${escapeXml(String(v))}</${k}>`).join('')
  return '<?xml version="1.0"?>\r\n' +
    '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">' +
    `<s:Body><u:${action} xmlns:u="${escapeXml(serviceType)}">${body}</u:${action}></s:Body></s:Envelope>`
}

export type SoapResult = { ok: true; values: Record<string, string> } | { ok: false; errorCode: number | null }

/** Parse a SOAP response: the action's out-arguments, or a UPnP fault code. */
export function parseSoapResponse(xml: string): SoapResult {
  if (/<(?:\w+:)?Fault>/i.test(xml)) {
    const code = tag(xml, 'errorCode')
    return { ok: false, errorCode: code !== null && /^\d+$/.test(code) ? Number(code) : null }
  }
  const resp = xml.match(/<(?:\w+:)?(\w+)Response(?:\s[^>]*)?>([\s\S]*?)<\/(?:\w+:)?\1Response>/i)
  if (!resp) return { ok: false, errorCode: null }
  const values: Record<string, string> = {}
  for (const m of resp[2]!.matchAll(/<(?:\w+:)?(New\w+)(?:\s[^>]*)?>([\s\S]*?)<\/(?:\w+:)?\1>/gi)) values[m[1]!] = decodeXml(m[2]!)
  for (const m of resp[2]!.matchAll(/<(?:\w+:)?(New\w+)\s*\/>/gi)) values[m[1]!] ??= ''
  return { ok: true, values }
}

export interface RawMapping {
  protocol: 'TCP' | 'UDP'
  externalPort: number
  internalClient: string
  internalPort: number
  description: string
  enabled: boolean
  leaseSec: number
  remoteHost: string
}

/** One GetGenericPortMappingEntry response → a mapping, or null if malformed. */
export function toMapping(v: Record<string, string>): RawMapping | null {
  const proto = (v.NewProtocol ?? '').toUpperCase()
  const ext = Number(v.NewExternalPort)
  const int = Number(v.NewInternalPort)
  const client = (v.NewInternalClient ?? '').trim()
  if ((proto !== 'TCP' && proto !== 'UDP') || !Number.isInteger(ext) || ext < 0 || ext > 65535 || !Number.isInteger(int) || int < 0 || int > 65535 || !client) return null
  return {
    protocol: proto,
    externalPort: ext,
    internalClient: client,
    internalPort: int,
    description: (v.NewPortMappingDescription ?? '').slice(0, 120),
    enabled: v.NewEnabled === undefined ? true : v.NewEnabled === '1' || v.NewEnabled.toLowerCase() === 'true',
    leaseSec: Number.isFinite(Number(v.NewLeaseDuration)) ? Number(v.NewLeaseDuration) : 0,
    remoteHost: (v.NewRemoteHost ?? '').trim()
  }
}

/** A control URL is only used if it is plain HTTP on the gateway itself (any port). */
export function isSafeControlUrl(url: string, gatewayIp: string): boolean {
  try {
    const u = new URL(url)
    return u.protocol === 'http:' && u.hostname === gatewayIp
  } catch {
    return false
  }
}
