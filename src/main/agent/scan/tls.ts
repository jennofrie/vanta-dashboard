import tls from 'node:tls'
import type { TlsInfo } from '@shared/types'

function nameOf(x: Record<string, string | string[] | undefined> | undefined): string | null {
  if (!x) return null
  const pick = (k: string) => {
    const v = x[k]
    return Array.isArray(v) ? v[0] : v
  }
  return pick('CN') ?? pick('O') ?? null
}

function sameDn(a: Record<string, unknown> | undefined, b: Record<string, unknown> | undefined): boolean {
  if (!a || !b) return false
  return JSON.stringify(a) === JSON.stringify(b)
}

interface Handshake {
  ok: boolean
  protocol: string | null
  cert: tls.PeerCertificate | null
  authError: string | null
}

function handshake(ip: string, port: number, timeoutMs: number, legacy: boolean): Promise<Handshake> {
  return new Promise((resolve) => {
    let done = false
    const opts: tls.ConnectionOptions = { host: ip, port, rejectUnauthorized: false, timeout: timeoutMs }
    if (legacy) {
      opts.minVersion = 'TLSv1'
      opts.maxVersion = 'TLSv1.1'
      opts.ciphers = 'DEFAULT@SECLEVEL=0'
    }
    let socket: tls.TLSSocket | undefined
    const finish = (h: Handshake) => {
      if (done) return
      done = true
      clearTimeout(t)
      socket?.destroy()
      resolve(h)
    }
    const fail = () => finish({ ok: false, protocol: null, cert: null, authError: null })
    const t = setTimeout(fail, timeoutMs + 200)
    try {
      socket = tls.connect(opts)
    } catch {
      return fail()
    }
    const s = socket
    s.once('secureConnect', () => {
      const cert = s.getPeerCertificate(false)
      finish({
        ok: true,
        protocol: s.getProtocol() ?? null,
        cert: cert && Object.keys(cert).length > 0 ? cert : null,
        authError: s.authorizationError ? String(s.authorizationError) : null
      })
    })
    s.once('error', fail)
    s.once('timeout', fail)
  })
}

/** Inspect a TLS endpoint: certificate, negotiated protocol, and whether TLS 1.0/1.1 is still accepted. */
export async function inspectTls(ip: string, port: number, timeoutMs = 3000): Promise<TlsInfo | null> {
  const modern = await handshake(ip, port, timeoutMs, false)
  const legacy = await handshake(ip, port, timeoutMs, true)
  if (!modern.ok && !legacy.ok) return null
  const h = modern.ok ? modern : legacy
  const cert = h.cert
  const subject = nameOf(cert?.subject as Record<string, string> | undefined)
  const issuer = nameOf(cert?.issuer as Record<string, string> | undefined)
  const selfSigned =
    h.authError === 'DEPTH_ZERO_SELF_SIGNED_CERT' ||
    h.authError === 'SELF_SIGNED_CERT_IN_CHAIN' ||
    (cert != null && sameDn(cert.subject as unknown as Record<string, unknown>, cert.issuer as unknown as Record<string, unknown>))
  const parse = (s: string | undefined) => {
    const n = s ? Date.parse(s) : NaN
    return Number.isFinite(n) ? n : null
  }
  return {
    subject,
    issuer,
    validFrom: parse(cert?.valid_from),
    validTo: parse(cert?.valid_to),
    selfSigned,
    protocol: modern.ok ? modern.protocol : legacy.protocol,
    legacyAccepted: legacy.ok && (legacy.protocol === 'TLSv1' || legacy.protocol === 'TLSv1.1')
  }
}
