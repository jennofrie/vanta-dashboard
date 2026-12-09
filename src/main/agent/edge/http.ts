// Small HTTP helpers for the edge audit and integrations. Bounded in size and time.
import http from 'node:http'
import https from 'node:https'

interface Opts {
  method?: 'GET' | 'POST'
  headers?: Record<string, string>
  body?: string
  maxBytes?: number
  deadlineMs?: number
}

/** One request with an overall deadline and a body cap. Null on network failure. */
export function request(url: string, o: Opts = {}): Promise<{ status: number; body: string } | null> {
  return new Promise((resolve) => {
    let settled = false
    let req: http.ClientRequest | undefined
    const done = (v: { status: number; body: string } | null) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolve(v)
    }
    const timer = setTimeout(() => {
      req?.destroy()
      done(null)
    }, o.deadlineMs ?? 5000)
    let u: URL
    try {
      u = new URL(url)
    } catch {
      done(null)
      return
    }
    const lib = u.protocol === 'https:' ? https : u.protocol === 'http:' ? http : null
    if (!lib) {
      done(null)
      return
    }
    const max = o.maxBytes ?? 262_144
    try {
      req = lib.request(u, { method: o.method ?? 'GET', headers: { 'User-Agent': 'VANTA UPnP/1.1', ...o.headers }, timeout: 4000 }, (res) => {
        let size = 0
        const chunks: Buffer[] = []
        res.on('data', (c: Buffer) => {
          size += c.length
          if (size > max) {
            req?.destroy()
            done(null)
            return
          }
          chunks.push(c)
        })
        res.on('end', () => done({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') }))
        res.on('error', () => done(null))
      })
      req.on('timeout', () => {
        req?.destroy()
        done(null)
      })
      req.on('error', () => done(null))
      if (o.body !== undefined) req.write(o.body)
      req.end()
    } catch {
      done(null)
    }
  })
}
