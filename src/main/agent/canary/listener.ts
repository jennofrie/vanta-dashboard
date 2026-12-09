// Real decoy listeners (node:net). Each connection is reported and closed immediately: no data is
// read beyond what the kernel buffers and nothing is ever sent, so there is nothing to exploit.
import net from 'node:net'
import type { CanaryHandle } from './tripwire'

export async function listenCanary(ip: string, ports: number[], onHit: (remoteIp: string, port: number) => void): Promise<CanaryHandle> {
  const servers: net.Server[] = []
  const listening: number[] = []
  const failed: Array<{ port: number; reason: string }> = []
  await Promise.all(ports.map((port) => new Promise<void>((resolve) => {
    const srv = net.createServer({ pauseOnConnect: true }, (sock) => {
      const remote = (sock.remoteAddress ?? '').replace(/^::ffff:/, '')
      sock.destroy()
      if (remote) onHit(remote, port)
    })
    srv.maxConnections = 32
    srv.once('error', (e: NodeJS.ErrnoException) => {
      failed.push({ port, reason: e.code === 'EADDRINUSE' ? 'port already in use' : e.code === 'EACCES' ? 'permission denied' : e.code ?? e.message })
      resolve()
    })
    srv.listen({ port, host: ip, exclusive: true }, () => {
      listening.push(port)
      servers.push(srv)
      resolve()
    })
  })))
  listening.sort((a, b) => a - b)
  return {
    listening,
    failed: failed.sort((a, b) => a.port - b.port),
    close: () => Promise.all(servers.map((s) => new Promise<void>((r) => s.close(() => r())))).then(() => undefined)
  }
}
