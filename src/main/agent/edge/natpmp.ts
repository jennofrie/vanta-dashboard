// NAT-PMP (RFC 6886) external address query: opcode 0 only, read-only.
import dgram from 'node:dgram'

/** Version 0, opcode 0 (public address request). */
export const NATPMP_REQUEST = Buffer.from([0, 0])

export interface NatPmpAnswer {
  resultCode: number
  externalIp: string | null
}

/** Parse a public-address response (12 bytes: ver, op=128, result, epoch, address). Pure. */
export function parseNatPmpResponse(buf: Buffer): NatPmpAnswer | null {
  if (buf.length < 12 || buf[0] !== 0 || buf[1] !== 128) return null
  const resultCode = buf.readUInt16BE(2)
  const ip = resultCode === 0 ? `${buf[8]}.${buf[9]}.${buf[10]}.${buf[11]}` : null
  return { resultCode, externalIp: ip }
}

/** Ask the gateway for its public address over UDP 5351. Never throws; null when unanswered. */
export function queryNatPmp(gatewayIp: string, timeoutMs = 1500): Promise<NatPmpAnswer | null> {
  return new Promise((resolve) => {
    let socket: dgram.Socket
    try {
      socket = dgram.createSocket('udp4')
    } catch {
      resolve(null)
      return
    }
    let done = false
    const finish = (v: NatPmpAnswer | null) => {
      if (done) return
      done = true
      clearTimeout(timer)
      try {
        socket.close()
      } catch {
        // closed
      }
      resolve(v)
    }
    const timer = setTimeout(() => finish(null), timeoutMs)
    socket.on('error', () => finish(null))
    socket.on('message', (msg, rinfo) => {
      if (rinfo.address === gatewayIp && rinfo.port === 5351) finish(parseNatPmpResponse(msg))
    })
    socket.send(NATPMP_REQUEST, 5351, gatewayIp, (err) => {
      if (err) finish(null)
    })
  })
}
