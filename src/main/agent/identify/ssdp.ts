import dgram from 'node:dgram'
import http from 'node:http'
import { inSubnet } from '../util/ip'

export interface SsdpInfo {
  server: string | null
  locations: string[]
  types: string[]
}

export interface SsdpDescription {
  friendlyName: string | null
  manufacturer: string | null
  modelName: string | null
  modelNumber: string | null
  deviceType: string | null
}

/** Parse an SSDP M-SEARCH response / NOTIFY into lower-cased headers. Pure. */
export function parseSsdpMessage(text: string): Record<string, string> | null {
  const lines = text.split(/\r?\n/)
  const first = lines[0] ?? ''
  if (!/^HTTP\/1\.[01] 200/i.test(first) && !/^NOTIFY \* HTTP/i.test(first)) return null
  const headers: Record<string, string> = {}
  for (const line of lines.slice(1)) {
    const idx = line.indexOf(':')
    if (idx <= 0) continue
    headers[line.slice(0, idx).trim().toLowerCase()] = line.slice(idx + 1).trim()
  }
  return headers
}

const ENTITIES: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" }

function decodeXml(s: string): string {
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
  const m = xml.match(new RegExp(`<(?:\\w+:)?${name}>([\\s\\S]*?)</(?:\\w+:)?${name}>`, 'i'))
  if (!m) return null
  const v = decodeXml(m[1]!).slice(0, 120)
  return v.length > 0 ? v : null
}

/** Parse the root <device> of a UPnP description document. Pure. */
export function parseDeviceDescription(xml: string): SsdpDescription | null {
  const dev = xml.match(/<(?:\w+:)?device>([\s\S]*)<\/(?:\w+:)?device>/i)
  if (!dev) return null
  // only the root device: cut nested deviceList to avoid picking sub-device fields
  const root = dev[1]!.replace(/<(?:\w+:)?deviceList>[\s\S]*<\/(?:\w+:)?deviceList>/i, '')
  return {
    friendlyName: tag(root, 'friendlyName'),
    manufacturer: tag(root, 'manufacturer'),
    modelName: tag(root, 'modelName'),
    modelNumber: tag(root, 'modelNumber'),
    deviceType: tag(root, 'deviceType')
  }
}

/**
 * A description URL is only fetched if it points back at the responding device itself,
 * over plain HTTP, inside the scoped subnet. Anything else is ignored (no SSRF, no egress).
 */
export function isSafeDescriptionUrl(url: string, ip: string, cidr: string): boolean {
  try {
    const u = new URL(url)
    return u.protocol === 'http:' && u.hostname === ip && inSubnet(ip, cidr)
  } catch {
    return false
  }
}

const SSDP_ADDR = '239.255.255.250'
const MSEARCH = Buffer.from(
  'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n'
)

/** Multicast M-SEARCH and collect replies for `windowMs`. Never throws. */
export function ssdpDiscover(windowMs = 2500, bindIp?: string): Promise<Map<string, SsdpInfo>> {
  const results = new Map<string, SsdpInfo>()
  return new Promise((resolve) => {
    let socket: dgram.Socket
    try {
      socket = dgram.createSocket({ type: 'udp4', reuseAddr: true })
    } catch {
      resolve(results)
      return
    }
    let done = false
    const finish = () => {
      if (done) return
      done = true
      try {
        socket.close()
      } catch {
        // closed
      }
      resolve(results)
    }
    socket.on('error', finish)
    socket.on('message', (msg, rinfo) => {
      const h = parseSsdpMessage(msg.toString('utf8'))
      if (!h) return
      const cur = results.get(rinfo.address) ?? { server: null, locations: [], types: [] }
      if (!cur.server && h.server) cur.server = h.server.slice(0, 160)
      if (h.location && !cur.locations.includes(h.location) && cur.locations.length < 4) cur.locations.push(h.location)
      const st = h.st ?? h.nt
      if (st && !cur.types.includes(st) && cur.types.length < 16) cur.types.push(st)
      results.set(rinfo.address, cur)
    })
    socket.bind(0, bindIp, () => {
      try {
        if (bindIp) socket.setMulticastInterface(bindIp)
        socket.setMulticastTTL(2)
      } catch {
        // best effort
      }
      const send = () => socket.send(MSEARCH, 1900, SSDP_ADDR, () => {})
      send()
      setTimeout(send, 400)
      setTimeout(finish, windowMs)
    })
  })
}

/**
 * Fetch + parse a UPnP description (≤64 KB). Returns null on any failure.
 * `timeout` on http.get is only an *idle* timeout: a device trickling one byte per second would
 * keep it open for hours and stall the sweep, so an overall deadline bounds the whole request.
 */
export function fetchDescription(url: string, deadlineMs = 4000): Promise<SsdpDescription | null> {
  return new Promise((resolve) => {
    let settled = false
    let req: http.ClientRequest | undefined
    const timer = setTimeout(() => {
      req?.destroy()
      done(null)
    }, deadlineMs)
    const done = (v: SsdpDescription | null) => {
      if (!settled) {
        settled = true
        clearTimeout(timer)
        resolve(v)
      }
    }
    try {
      req = http.get(url, { timeout: 2500, headers: { 'User-Agent': 'VANTA/1.0 UPnP/1.1' } }, (res) => {
        if ((res.statusCode ?? 0) >= 400) {
          res.resume()
          done(null)
          return
        }
        let size = 0
        const chunks: Buffer[] = []
        res.on('data', (c: Buffer) => {
          size += c.length
          if (size > 65_536) {
            req?.destroy()
            done(null)
            return
          }
          chunks.push(c)
        })
        res.on('end', () => done(parseDeviceDescription(Buffer.concat(chunks).toString('utf8'))))
        res.on('error', () => done(null))
      })
      req.on('timeout', () => {
        req?.destroy()
        done(null)
      })
      req.on('error', () => done(null))
    } catch {
      done(null)
    }
  })
}
