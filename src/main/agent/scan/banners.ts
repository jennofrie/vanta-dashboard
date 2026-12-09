// Pure banner/response parsers. No I/O. Each returns null when the input is not recognised.

export interface ProductVersion {
  product: string
  version: string | null
}

// eslint-disable-next-line no-control-regex -- stripping control bytes from untrusted banners is the point
const clean = (s: string) => s.replace(/[\x00-\x08\x0b-\x1f\x7f]/g, '').trim()

/** "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6" → OpenSSH 8.9p1 */
export function parseSshBanner(line: string): ProductVersion & { raw: string } | null {
  const m = /^SSH-(\d\.\d+)-([^\s\r\n]+)(?:\s+([^\r\n]*))?/.exec(line)
  if (!m) return null
  const sw = m[2]!
  const raw = clean(line.split(/\r?\n/)[0]!)
  const known: [RegExp, string][] = [
    [/^OpenSSH_([\w.]+)/i, 'OpenSSH'],
    [/^dropbear_([\w.]+)/i, 'Dropbear sshd'],
    [/^dropbear$/i, 'Dropbear sshd'],
    [/^libssh[_-]([\w.]+)/i, 'libssh'],
    [/^Cisco-([\w.]+)/i, 'Cisco SSH'],
    [/^ROSSSH/i, 'MikroTik RouterOS sshd']
  ]
  for (const [re, product] of known) {
    const k = re.exec(sw)
    if (k) return { product, version: k[1] ?? null, raw }
  }
  const [name, ver] = sw.split('_')
  return { product: name!, version: ver ?? null, raw }
}

/** FTP 220 greeting → product/version where the server advertises it. */
export function parseFtpBanner(text: string): ProductVersion | null {
  const line = clean(text.split(/\r?\n/)[0] ?? '')
  if (!/^220[ -]/.test(line)) return null
  const rules: [RegExp, string][] = [
    [/vsFTPd\s+([\d.]+)/i, 'vsftpd'],
    [/ProFTPD\s+([\d.]+[a-z]?)/i, 'ProFTPD'],
    [/Pure-FTPd/i, 'Pure-FTPd'],
    [/FileZilla Server\s*(?:version\s*)?([\d.]+)?/i, 'FileZilla Server'],
    [/Microsoft FTP Service/i, 'Microsoft ftpd']
  ]
  for (const [re, product] of rules) {
    const m = re.exec(line)
    if (m) return { product, version: m[1] ?? null }
  }
  return { product: 'FTP', version: null }
}

/** SMTP 220 greeting. */
export function parseSmtpBanner(text: string): ProductVersion | null {
  const line = clean(text.split(/\r?\n/)[0] ?? '')
  if (!/^220[ -]/.test(line)) return null
  const rules: [RegExp, string][] = [
    [/Exim\s+([\d.]+)/i, 'Exim smtpd'],
    [/Postfix/i, 'Postfix smtpd'],
    [/Sendmail\s+([\d.]+)/i, 'Sendmail'],
    [/Microsoft ESMTP MAIL Service/i, 'Microsoft Exchange smtpd']
  ]
  for (const [re, product] of rules) {
    const m = re.exec(line)
    if (m) return { product, version: m[1] ?? null }
  }
  return { product: 'SMTP', version: null }
}

export interface HttpInfo {
  status: number
  server: string | null
  poweredBy: string | null
  title: string | null
  wwwAuthenticate: string | null
  location: string | null
  body: string
}

const ENTITIES: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' }
export function decodeEntities(s: string): string {
  return s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (all, e: string) => {
    if (e[0] === '#') {
      const n = e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10)
      return Number.isFinite(n) && n > 0 && n < 0x110000 ? String.fromCodePoint(n) : all
    }
    return ENTITIES[e.toLowerCase()] ?? all
  })
}

/** Parse a raw HTTP/1.x response (headers + start of body). */
export function parseHttpResponse(raw: string): HttpInfo | null {
  const m = /^HTTP\/\d(?:\.\d)?\s+(\d{3})/.exec(raw)
  if (!m) return null
  const split = raw.indexOf('\r\n\r\n')
  const head = split >= 0 ? raw.slice(0, split) : raw
  const body = split >= 0 ? raw.slice(split + 4) : ''
  const headers = new Map<string, string>()
  for (const line of head.split('\r\n').slice(1)) {
    const i = line.indexOf(':')
    if (i > 0) {
      const k = line.slice(0, i).trim().toLowerCase()
      if (!headers.has(k)) headers.set(k, clean(line.slice(i + 1)))
    }
  }
  const t = /<title[^>]*>([\s\S]{0,300}?)<\/title>/i.exec(body)
  const title = t ? clean(decodeEntities(t[1]!).replace(/\s+/g, ' ')).slice(0, 120) || null : null
  return {
    status: Number(m[1]),
    server: headers.get('server') ?? null,
    poweredBy: headers.get('x-powered-by') ?? null,
    title,
    wwwAuthenticate: headers.get('www-authenticate') ?? null,
    location: headers.get('location') ?? null,
    body
  }
}

/**
 * "Apache/2.4.49 (Unix) OpenSSL/1.0.1f PHP/7.4.3" → [Apache httpd 2.4.49, OpenSSL 1.0.1f, PHP 7.4.3]
 * Product names are normalised to the names the CVE rules match on.
 */
export function parseServerHeader(value: string): ProductVersion[] {
  const out: ProductVersion[] = []
  const names: [RegExp, string][] = [
    [/^apache$/i, 'Apache httpd'],
    [/^nginx$/i, 'nginx'],
    [/^microsoft-iis$/i, 'Microsoft IIS httpd'],
    [/^openssl$/i, 'OpenSSL'],
    [/^php$/i, 'PHP'],
    [/^lighttpd$/i, 'lighttpd'],
    [/^openresty$/i, 'OpenResty'],
    [/^jetty$/i, 'Jetty'],
    [/^boa$/i, 'Boa'],
    [/^mini_httpd$/i, 'mini_httpd'],
    [/^gsoap$/i, 'gSOAP']
  ]
  for (const m of value.matchAll(/([A-Za-z][\w.-]*?)\/(\d[\w.-]*)/g)) {
    const raw = m[1]!
    const product = names.find(([re]) => re.test(raw))?.[1] ?? raw
    out.push({ product, version: m[2]! })
  }
  if (out.length === 0 && value.trim()) {
    const word = value.trim().split(/[\s/(]/)[0]!
    const product = names.find(([re]) => re.test(word))?.[1] ?? word
    out.push({ product, version: null })
  }
  return out
}

/** MySQL/MariaDB initial handshake packet → server version string. */
export function parseMysqlHandshake(buf: Buffer): ProductVersion | null {
  if (buf.length < 6) return null
  const len = buf.readUIntLE(0, 3)
  if (len < 2 || len > 0xffff) return null
  const proto = buf[4]
  if (proto === 0xff) {
    // error packet (e.g. "Host is not allowed to connect") — still a MySQL server
    return { product: 'MySQL', version: null }
  }
  if (proto !== 10) return null
  const end = buf.indexOf(0, 5)
  if (end < 0) return null
  const ver = buf.subarray(5, end).toString('latin1')
  if (!/^\d+\.\d+/.test(ver)) return null
  const maria = /mariadb/i.test(ver)
  const v = /^(?:5\.5\.5-)?(\d+\.\d+\.\d+)/.exec(ver)
  return { product: maria ? 'MariaDB' : 'MySQL', version: v ? v[1]! : ver }
}

export type RedisAuth = 'open' | 'auth-required' | 'unknown'
/** Reply to a bare "PING\r\n". */
export function parseRedisPing(text: string): RedisAuth {
  if (/^\+PONG/.test(text)) return 'open'
  if (/^-(NOAUTH|ERR operation not permitted|DENIED|WRONGPASS)/i.test(text)) return 'auth-required'
  return 'unknown'
}

/** Reply to "version\r\n". */
export function parseMemcachedVersion(text: string): string | null {
  const m = /^VERSION\s+([\w.-]+)/.exec(text)
  return m ? m[1]! : null
}

/** MQTT 3.1.1 CONNECT with no credentials. */
export function mqttConnectPacket(): Buffer {
  const clientId = Buffer.from('vanta-probe')
  const varHeader = Buffer.from([0x00, 0x04, 0x4d, 0x51, 0x54, 0x54, 0x04, 0x02, 0x00, 0x0a])
  const payload = Buffer.concat([Buffer.from([0x00, clientId.length]), clientId])
  const remaining = varHeader.length + payload.length
  return Buffer.concat([Buffer.from([0x10, remaining]), varHeader, payload])
}

/** MQTT DISCONNECT: pipelined after CONNECT so the broker sees a clean session end. */
export const MQTT_DISCONNECT = Buffer.from([0xe0, 0x00])

export type MqttAuth = 'anonymous' | 'auth-required' | 'unknown'
/** CONNACK return code 0 = accepted without credentials; 4/5 = bad credentials / not authorised. */
export function parseMqttConnack(buf: Buffer): MqttAuth {
  if (buf.length < 4 || buf[0] !== 0x20 || buf[1] !== 0x02) return 'unknown'
  const rc = buf[3]
  if (rc === 0) return 'anonymous'
  if (rc === 4 || rc === 5) return 'auth-required'
  return 'unknown'
}

/** Docker Engine GET /version JSON body. */
export function parseDockerVersion(body: string): { version: string; apiVersion: string | null; os: string | null } | null {
  try {
    const j = JSON.parse(body) as Record<string, unknown>
    if (typeof j.Version !== 'string' || typeof j.ApiVersion !== 'string') return null
    return { version: j.Version, apiVersion: j.ApiVersion, os: typeof j.Os === 'string' ? j.Os : null }
  } catch {
    return null
  }
}

/** Elasticsearch GET / JSON body. */
export function parseElasticRoot(body: string): string | null {
  try {
    const j = JSON.parse(body) as { version?: { number?: unknown }; tagline?: unknown }
    if (typeof j.tagline === 'string' && /for search/i.test(j.tagline) && typeof j.version?.number === 'string') return j.version.number
    return null
  } catch {
    return null
  }
}

/** RTSP OPTIONS response → Server header. */
export function parseRtspServer(text: string): string | null {
  if (!/^RTSP\/1\.\d\s+\d{3}/.test(text)) return null
  const m = /\r\nServer:\s*([^\r\n]+)/i.exec(text)
  return m ? clean(m[1]!) : 'RTSP'
}

/** POP3 / IMAP greetings. */
export function parseMailGreeting(text: string): ProductVersion | null {
  const line = clean(text.split(/\r?\n/)[0] ?? '')
  if (!/^(\+OK|\* OK)/.test(line)) return null
  const rules: [RegExp, string][] = [
    [/Dovecot/i, 'Dovecot'],
    [/Cyrus/i, 'Cyrus'],
    [/Courier/i, 'Courier'],
    [/Microsoft Exchange/i, 'Microsoft Exchange']
  ]
  for (const [re, product] of rules) if (re.test(line)) return { product, version: null }
  return { product: line.startsWith('+OK') ? 'POP3' : 'IMAP', version: null }
}
