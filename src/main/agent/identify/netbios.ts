import dgram from 'node:dgram'

// NetBIOS Node Status (NBSTAT) — RFC 1002 §4.2.17/18. Sending one query to every in-scope
// address also makes the OS resolve each address via ARP, which populates the neighbor table
// for devices that ignore NetBIOS entirely (the unprivileged "ARP priming" sweep).

export interface NetbiosInfo {
  name: string | null
  workgroup: string | null
  mac: string | null
}

/** First-level encode the wildcard name "*" padded to 16 bytes → 32 ASCII chars. */
function encodeWildcard(): Buffer {
  const raw = Buffer.alloc(16, 0)
  raw[0] = 0x2a // '*'
  const out = Buffer.alloc(32)
  for (let i = 0; i < 16; i++) {
    out[i * 2] = 0x41 + (raw[i]! >> 4)
    out[i * 2 + 1] = 0x41 + (raw[i]! & 0x0f)
  }
  return out
}

export function encodeNbstatQuery(txid: number): Buffer {
  const buf = Buffer.alloc(50)
  buf.writeUInt16BE(txid & 0xffff, 0)
  buf.writeUInt16BE(0x0000, 2) // flags: query
  buf.writeUInt16BE(1, 4) // qdcount
  buf[12] = 0x20
  encodeWildcard().copy(buf, 13)
  buf[45] = 0x00
  buf.writeUInt16BE(0x0021, 46) // NBSTAT
  buf.writeUInt16BE(0x0001, 48) // IN
  return buf
}

function skipName(buf: Buffer, off: number): number {
  if (off >= buf.length) return -1
  if ((buf[off]! & 0xc0) === 0xc0) return off + 2
  while (off < buf.length) {
    const len = buf[off]!
    if (len === 0) return off + 1
    off += len + 1
  }
  return -1
}

function clean(name: Buffer): string {
  // eslint-disable-next-line no-control-regex
  return name.toString('latin1').replace(/[\x00-\x1f]/g, '').trim()
}

/** Parse an NBSTAT response. Returns null for anything malformed. Pure, bounds-checked. */
export function parseNbstatResponse(buf: Buffer): NetbiosInfo | null {
  if (buf.length < 12) return null
  const flags = buf.readUInt16BE(2)
  if ((flags & 0x8000) === 0) return null // not a response
  if (buf.readUInt16BE(6) < 1) return null // no answers
  let off = skipName(buf, 12)
  if (off < 0 || off + 10 > buf.length) return null
  const type = buf.readUInt16BE(off)
  if (type !== 0x0021) return null
  const rdlength = buf.readUInt16BE(off + 8)
  off += 10
  if (off + rdlength > buf.length || rdlength < 1) return null
  const count = buf[off]!
  off += 1
  let name: string | null = null
  let workgroup: string | null = null
  for (let i = 0; i < count; i++) {
    if (off + 18 > buf.length) return null
    const n = clean(buf.subarray(off, off + 15))
    const suffix = buf[off + 15]!
    const nflags = buf.readUInt16BE(off + 16)
    const group = (nflags & 0x8000) !== 0
    if (suffix === 0x00 && !group && !name && n) name = n
    if (suffix === 0x00 && group && !workgroup && n) workgroup = n
    off += 18
  }
  let mac: string | null = null
  if (off + 6 <= buf.length) {
    const bytes = [...buf.subarray(off, off + 6)]
    if (bytes.some((b) => b !== 0)) mac = bytes.map((b) => b.toString(16).padStart(2, '0').toUpperCase()).join(':')
  }
  if (!name && !workgroup) return null
  return { name, workgroup, mac }
}

export interface NetbiosSweepOpts {
  /** How long to wait for replies after the last packet is sent. */
  listenMs?: number
  /** false → send a 1-byte datagram to the discard port instead (ARP priming only, no NetBIOS). */
  names?: boolean
  batchSize?: number
  batchGapMs?: number
}

/**
 * Send an NBSTAT query to every target (UDP/137) and collect replies by source IP.
 * Never throws: socket errors simply yield fewer results.
 */
export function netbiosSweep(targets: string[], opts: NetbiosSweepOpts = {}): Promise<Map<string, NetbiosInfo>> {
  const listenMs = opts.listenMs ?? 1500
  const batchSize = opts.batchSize ?? 64
  const gap = opts.batchGapMs ?? 15
  const results = new Map<string, NetbiosInfo>()
  return new Promise((resolve) => {
    let socket: dgram.Socket
    try {
      socket = dgram.createSocket({ type: 'udp4', reuseAddr: true })
    } catch {
      resolve(results)
      return
    }
    let finished = false
    const finish = () => {
      if (finished) return
      finished = true
      try {
        socket.close()
      } catch {
        // already closed
      }
      resolve(results)
    }
    let bound = false
    socket.on('error', () => {
      // ICMP unreachable etc. are ignorable once running; a bind failure must still end the sweep.
      if (!bound) finish()
    })
    socket.on('message', (msg, rinfo) => {
      const info = parseNbstatResponse(msg)
      if (info) results.set(rinfo.address, info)
    })
    socket.bind(0, () => {
      bound = true
      let i = 0
      const names = opts.names ?? true
      const query = names ? encodeNbstatQuery(0x5641) : Buffer.from([0])
      const port = names ? 137 : 9
      const sendBatch = () => {
        if (finished) return
        for (const ip of targets.slice(i, i + batchSize)) {
          socket.send(query, port, ip, () => {
            /* per-packet errors are expected for dead hosts */
          })
        }
        i += batchSize
        if (i < targets.length) setTimeout(sendBatch, gap)
        else setTimeout(finish, listenMs)
      }
      sendBatch()
    })
  })
}
