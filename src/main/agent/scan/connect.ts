import net from 'node:net'
import tls from 'node:tls'
import { mapLimit } from '../util/pool'

/** TCP connect probe: true only when the port accepts the connection within timeoutMs. */
export function tcpConnect(ip: string, port: number, timeoutMs: number, signal?: AbortSignal): Promise<boolean> {
  return new Promise((resolve) => {
    if (signal?.aborted) return resolve(false)
    const socket = new net.Socket()
    let done = false
    const finish = (open: boolean) => {
      if (done) return
      done = true
      signal?.removeEventListener('abort', onAbort)
      socket.destroy()
      resolve(open)
    }
    const onAbort = () => finish(false)
    signal?.addEventListener('abort', onAbort, { once: true })
    socket.setTimeout(timeoutMs)
    socket.once('connect', () => finish(true))
    socket.once('timeout', () => finish(false))
    socket.once('error', () => finish(false))
    socket.connect(port, ip)
  })
}

export interface PortScanOpts {
  timeoutMs: number
  concurrency: number
  signal?: AbortSignal
  connect?: typeof tcpConnect
}

/** Connect-scan `ports` on one host; returns the open ports in ascending order. */
export async function scanPorts(ip: string, ports: readonly number[], opts: PortScanOpts): Promise<number[]> {
  const connect = opts.connect ?? tcpConnect
  const res = await mapLimit(ports, opts.concurrency, async (p) => ((await connect(ip, p, opts.timeoutMs, opts.signal)) ? p : null), opts.signal)
  return res.filter((p): p is number => typeof p === 'number').sort((a, b) => a - b)
}

export interface ExchangeOpts {
  /** Bytes to send right after connecting (omit to just read a greeting). */
  send?: Buffer | string
  /** Wrap in TLS (certificate not verified — we only read banners). */
  tls?: boolean
  /** Overall deadline from connect start. */
  timeoutMs?: number
  /** Stop reading after this much silence once some data arrived. */
  idleMs?: number
  maxBytes?: number
  signal?: AbortSignal
}

/**
 * Connect, optionally send a payload, collect up to maxBytes of response.
 * Never rejects: returns whatever was received (possibly empty) or null when the connection failed.
 */
export function exchange(ip: string, port: number, opts: ExchangeOpts = {}): Promise<Buffer | null> {
  const timeoutMs = opts.timeoutMs ?? 2500
  const idleMs = opts.idleMs ?? 300
  const maxBytes = opts.maxBytes ?? 16 * 1024
  return new Promise((resolve) => {
    if (opts.signal?.aborted) return resolve(null)
    const chunks: Buffer[] = []
    let size = 0
    let connected = false
    let done = false
    let idle: ReturnType<typeof setTimeout> | null = null
    const socket: net.Socket = opts.tls
      ? tls.connect({ host: ip, port, rejectUnauthorized: false, timeout: timeoutMs })
      : net.connect({ host: ip, port })
    const deadline = setTimeout(() => finish(), timeoutMs)
    const finish = () => {
      if (done) return
      done = true
      clearTimeout(deadline)
      if (idle) clearTimeout(idle)
      opts.signal?.removeEventListener('abort', finish)
      socket.destroy()
      resolve(connected ? Buffer.concat(chunks, size) : null)
    }
    opts.signal?.addEventListener('abort', finish, { once: true })
    socket.once(opts.tls ? 'secureConnect' : 'connect', () => {
      connected = true
      if (opts.send !== undefined) socket.write(opts.send)
    })
    socket.on('data', (d: Buffer) => {
      const take = d.subarray(0, Math.max(0, maxBytes - size))
      chunks.push(take)
      size += take.length
      if (size >= maxBytes) return finish()
      if (idle) clearTimeout(idle)
      idle = setTimeout(finish, idleMs)
    })
    socket.once('end', finish)
    socket.once('close', finish)
    socket.once('error', finish)
  })
}
