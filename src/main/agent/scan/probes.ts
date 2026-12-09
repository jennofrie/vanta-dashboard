// Safe, read-only service probes. Each sends at most a protocol greeting / version request
// (the same requests nmap -sV sends) and never attempts credentials beyond the anonymous FTP/MQTT
// checks that standard auditing tools perform.
import type { OpenPort } from '@shared/types'
import { exchange } from './connect'
import { TLS_PORTS, WELL_KNOWN } from './ports'
import {
  mqttConnectPacket, parseDockerVersion, parseElasticRoot, parseFtpBanner, parseHttpResponse, parseMailGreeting,
  parseMemcachedVersion, parseMqttConnack, MQTT_DISCONNECT, parseMysqlHandshake, parseRedisPing, parseRtspServer, parseServerHeader,
  parseSmtpBanner, parseSshBanner, type MqttAuth, type ProductVersion, type RedisAuth
} from './banners'

export interface ProbeFlags {
  ftpAnonymous?: boolean
  redis?: RedisAuth
  mqtt?: MqttAuth
  dockerVersion?: string
  elasticVersion?: string
  memcachedVersion?: string
  /** Extra software parsed from HTTP Server / X-Powered-By headers. */
  components?: ProductVersion[]
  httpTitle?: string
  httpAuth?: boolean
}

export interface ProbeResult {
  port: OpenPort
  flags: ProbeFlags
}

export const HTTP_PORTS = new Set([80, 81, 3000, 5000, 7080, 8000, 8001, 8008, 8060, 8080, 8081, 8088, 8123, 8200, 8888, 8889, 9000, 9090, 9091, 10000, 32400])
export const HTTPS_PORTS = new Set([443, 4443, 5001, 8443, 9443])

const text = (b: Buffer | null) => (b ? b.toString('latin1') : '')
// eslint-disable-next-line no-control-regex -- stripping control bytes from untrusted banners is the point
const firstLine = (s: string) => s.split(/\r?\n/)[0]!.replace(/[\x00-\x1f\x7f]/g, '').trim().slice(0, 160)

export type Exchange = typeof exchange

async function ftpAnonymous(ip: string, port: number, ex: Exchange, signal?: AbortSignal): Promise<boolean> {
  // Pipelined: servers that support it reply 331 then 230. A 230 anywhere means anonymous login works.
  const r = text(await ex(ip, port, { send: 'USER anonymous\r\nPASS vanta@example.invalid\r\nQUIT\r\n', timeoutMs: 4000, idleMs: 800, signal }))
  return /(^|\n)230[ -]/.test(r)
}

function httpRequest(ip: string, path: string): string {
  return `GET ${path} HTTP/1.0\r\nHost: ${ip}\r\nUser-Agent: VANTA-LAN-Audit\r\nAccept: */*\r\nConnection: close\r\n\r\n`
}

export async function probeService(ip: string, port: number, signal?: AbortSignal, ex: Exchange = exchange): Promise<ProbeResult> {
  const out: OpenPort = { port, service: WELL_KNOWN[port] ?? null, product: null, version: null, banner: null, cpe: [], tls: null }
  const flags: ProbeFlags = {}
  const set = (pv: ProductVersion | null) => {
    if (pv) {
      out.product = pv.product
      out.version = pv.version
    }
  }

  try {
    if (port === 2375) {
      const r = parseHttpResponse(text(await ex(ip, port, { send: httpRequest(ip, '/version'), signal })))
      const d = r ? parseDockerVersion(r.body) : null
      if (d) {
        out.service = 'docker'
        set({ product: 'Docker Engine API', version: d.version })
        out.banner = `Docker ${d.version} (API ${d.apiVersion ?? '?'}) ${d.os ?? ''}`.trim()
        flags.dockerVersion = d.version
      }
      return { port: out, flags }
    }
    if (port === 9200) {
      const r = parseHttpResponse(text(await ex(ip, port, { send: httpRequest(ip, '/'), signal })))
      const v = r && r.status === 200 ? parseElasticRoot(r.body) : null
      if (v) {
        set({ product: 'Elasticsearch', version: v })
        out.banner = `Elasticsearch ${v} (no authentication)`
        flags.elasticVersion = v
      } else if (r) {
        out.banner = `HTTP ${r.status}`
      }
      return { port: out, flags }
    }
    if (HTTP_PORTS.has(port) || HTTPS_PORTS.has(port)) {
      const tlsOn = HTTPS_PORTS.has(port)
      const r = parseHttpResponse(text(await ex(ip, port, { send: httpRequest(ip, '/'), tls: tlsOn, timeoutMs: 3000, signal })))
      if (r) {
        out.service = tlsOn ? 'https' : 'http'
        const comps = [...(r.server ? parseServerHeader(r.server) : []), ...(r.poweredBy ? parseServerHeader(r.poweredBy) : [])]
        const main = comps[0] ?? null
        set(main)
        flags.components = comps
        if (r.title) flags.httpTitle = r.title
        flags.httpAuth = r.status === 401 || r.wwwAuthenticate != null
        out.banner = [`HTTP ${r.status}`, r.server, r.title ? `“${r.title}”` : null].filter(Boolean).join(' · ')
      }
      return { port: out, flags }
    }
    switch (port) {
      case 22:
      case 2222: {
        const s = text(await ex(ip, port, { signal }))
        const b = parseSshBanner(s)
        if (b) {
          out.service = 'ssh'
          set(b)
          out.banner = b.raw
        }
        break
      }
      case 21:
      case 2121: {
        const s = text(await ex(ip, port, { signal, idleMs: 400 }))
        set(parseFtpBanner(s))
        if (s) out.banner = firstLine(s)
        if (/^220/.test(s)) flags.ftpAnonymous = await ftpAnonymous(ip, port, ex, signal)
        break
      }
      case 25:
      case 587: {
        const s = text(await ex(ip, port, { signal, idleMs: 500 }))
        set(parseSmtpBanner(s))
        if (s) out.banner = firstLine(s)
        break
      }
      case 110:
      case 143: {
        const s = text(await ex(ip, port, { signal }))
        set(parseMailGreeting(s))
        if (s) out.banner = firstLine(s)
        break
      }
      case 554:
      case 8554: {
        const s = text(await ex(ip, port, { send: `OPTIONS rtsp://${ip}:${port}/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: VANTA\r\n\r\n`, signal }))
        const server = parseRtspServer(s)
        if (server) {
          out.service = 'rtsp'
          const pv = parseServerHeader(server)[0] ?? null
          set(pv)
          out.banner = server
        }
        break
      }
      case 3306: {
        const b = await ex(ip, port, { signal })
        const pv = b ? parseMysqlHandshake(b) : null
        if (pv) {
          out.service = 'mysql'
          set(pv)
          out.banner = `${pv.product} ${pv.version ?? ''}`.trim()
        }
        break
      }
      case 6379: {
        const s = text(await ex(ip, port, { send: 'PING\r\n', signal }))
        const auth = parseRedisPing(s)
        if (auth !== 'unknown') {
          out.service = 'redis'
          out.product = 'Redis'
          flags.redis = auth
          out.banner = auth === 'open' ? 'Redis (no authentication)' : 'Redis (authentication required)'
        }
        break
      }
      case 11211: {
        const v = parseMemcachedVersion(text(await ex(ip, port, { send: 'version\r\n', signal })))
        if (v) {
          set({ product: 'Memcached', version: v })
          flags.memcachedVersion = v
          out.banner = `Memcached ${v}`
        }
        break
      }
      case 1883: {
        const b = await ex(ip, port, { send: Buffer.concat([mqttConnectPacket(), MQTT_DISCONNECT]), signal })
        const auth = b ? parseMqttConnack(b) : 'unknown'
        if (auth !== 'unknown') {
          out.service = 'mqtt'
          out.product = 'MQTT broker'
          flags.mqtt = auth
          out.banner = auth === 'anonymous' ? 'MQTT (anonymous access accepted)' : 'MQTT (authentication required)'
        }
        break
      }
      default: {
        if (TLS_PORTS.has(port)) break
        // passive grab: many services greet first (telnet, VNC "RFB 003.008", etc.)
        const s = text(await ex(ip, port, { signal, timeoutMs: 1500 }))
        if (s) {
          out.banner = firstLine(s) || null
          if (/^RFB \d{3}\.\d{3}/.test(s)) {
            out.service = 'vnc'
            out.product = 'VNC'
            out.version = s.slice(4, 11)
          }
        }
      }
    }
  } catch {
    // probes are best-effort
  }
  return { port: out, flags }
}
