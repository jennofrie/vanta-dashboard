import net from 'node:net'
import { execFile } from 'node:child_process'
import { isIPv4 } from '../util/ip'

export interface PingResult {
  alive: boolean
  rttMs: number | null
}

/** Ports that commonly answer (accept or actively refuse) on LAN devices of every class. */
export const LIVENESS_PORTS = [80, 443, 22, 445, 139, 62078, 8080, 554, 9100, 7000]

/**
 * One TCP connect attempt. An accepted connection OR an active refusal (RST → ECONNREFUSED)
 * both prove the host is up; the elapsed time is a good RTT estimate.
 */
export function tcpKnock(ip: string, port: number, timeoutMs: number): Promise<PingResult> {
  return new Promise((resolve) => {
    const start = performance.now()
    const socket = new net.Socket()
    let done = false
    const finish = (alive: boolean) => {
      if (done) return
      done = true
      socket.destroy()
      resolve({ alive, rttMs: alive ? Math.max(0.1, Math.round((performance.now() - start) * 10) / 10) : null })
    }
    socket.setTimeout(timeoutMs)
    socket.once('connect', () => finish(true))
    socket.once('timeout', () => finish(false))
    socket.once('error', (err: NodeJS.ErrnoException) => finish(err.code === 'ECONNREFUSED'))
    socket.connect(port, ip)
  })
}

/** Knock on LIVENESS_PORTS three at a time; resolve on the first sign of life. */
export async function tcpPing(ip: string, timeoutMs = 600, ports = LIVENESS_PORTS): Promise<PingResult> {
  for (let i = 0; i < ports.length; i += 3) {
    const batch = await Promise.all(ports.slice(i, i + 3).map((p) => tcpKnock(ip, p, timeoutMs)))
    const hit = batch.filter((r) => r.alive).sort((a, b) => (a.rttMs ?? 0) - (b.rttMs ?? 0))[0]
    if (hit) return hit
  }
  return { alive: false, rttMs: null }
}

/** Extract the RTT from one-shot ping output on Linux / macOS / Windows (any locale using "time"). */
export function parsePingRtt(output: string): number | null {
  const m = output.match(/time[=<]\s*([\d.,]+)\s*ms/i) ?? output.match(/[=<]\s*([\d.,]+)\s*ms\b/i)
  if (!m) return null
  const v = Number(m[1]!.replace(',', '.'))
  return Number.isFinite(v) ? Math.max(0.1, v) : null
}

export function pingArgs(ip: string, platform: NodeJS.Platform): string[] {
  if (platform === 'win32') return ['-n', '1', '-w', '1000', ip]
  if (platform === 'darwin') return ['-c', '1', '-t', '1', ip]
  return ['-c', '1', '-W', '1', ip]
}

/** ICMP echo through the OS `ping` binary (no raw-socket privilege needed in VANTA itself). */
export function icmpPing(ip: string, platform: NodeJS.Platform = process.platform): Promise<PingResult> {
  if (!isIPv4(ip)) return Promise.resolve({ alive: false, rttMs: null })
  return new Promise((resolve) => {
    execFile('ping', pingArgs(ip, platform), { timeout: 2500, windowsHide: true }, (err, stdout) => {
      const rtt = parsePingRtt(String(stdout ?? ''))
      // exit code 0 = reply received (Windows can exit 0 on "unreachable", so require an RTT)
      resolve({ alive: !err && rtt !== null, rttMs: rtt })
    })
  })
}

/** Map an RTT to the 0–100 "reachability" score shown in the design's signal chip. */
export function reachabilityScore(online: boolean, rttMs: number | null): number {
  if (!online) return 0
  if (rttMs === null) return 60
  if (rttMs <= 5) return 100
  if (rttMs >= 500) return 10
  // log-ish falloff: 5ms → 100, 50ms → ~65, 200ms → ~35
  return Math.max(10, Math.min(100, Math.round(100 - Math.log10(rttMs / 5) * 35)))
}
