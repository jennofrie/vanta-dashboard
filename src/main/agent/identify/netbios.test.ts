import { describe, it, expect } from 'vitest'
import { encodeNbstatQuery, parseNbstatResponse } from './netbios'

function nameEntry(name: string, suffix: number, group: boolean): Buffer {
  const b = Buffer.alloc(18, 0x20)
  b.write(name.padEnd(15, ' '), 0, 'latin1')
  b[15] = suffix
  b.writeUInt16BE(group ? 0x8400 : 0x0400, 16)
  return b
}

function response(entries: Buffer[], mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55], compressed = false): Buffer {
  const header = Buffer.alloc(12)
  header.writeUInt16BE(0x5641, 0)
  header.writeUInt16BE(0x8400, 2) // response, authoritative
  header.writeUInt16BE(0, 4)
  header.writeUInt16BE(1, 6)
  const name = compressed ? Buffer.from([0xc0, 0x0c]) : Buffer.concat([Buffer.from([0x20]), Buffer.alloc(32, 0x41), Buffer.from([0])])
  const rdata = Buffer.concat([Buffer.from([entries.length]), ...entries, Buffer.from(mac), Buffer.alloc(40)])
  const rr = Buffer.alloc(10)
  rr.writeUInt16BE(0x0021, 0)
  rr.writeUInt16BE(0x0001, 2)
  rr.writeUInt32BE(0, 4)
  rr.writeUInt16BE(rdata.length, 8)
  return Buffer.concat([header, name, rr, rdata])
}

describe('NBSTAT codec', () => {
  it('encodes the wildcard query (RFC 1002)', () => {
    const q = encodeNbstatQuery(0x1234)
    expect(q.length).toBe(50)
    expect(q.readUInt16BE(0)).toBe(0x1234)
    expect(q[12]).toBe(0x20)
    expect(q.subarray(13, 15).toString('latin1')).toBe('CK') // '*' = 0x2A
    expect(q.subarray(15, 45).toString('latin1')).toBe('A'.repeat(30))
    expect(q.readUInt16BE(46)).toBe(0x21)
  })
  it('parses workstation name, workgroup and MAC', () => {
    const buf = response([nameEntry('DESKTOP-7QK2', 0x00, false), nameEntry('WORKGROUP', 0x00, true), nameEntry('DESKTOP-7QK2', 0x20, false)])
    expect(parseNbstatResponse(buf)).toEqual({ name: 'DESKTOP-7QK2', workgroup: 'WORKGROUP', mac: '00:11:22:33:44:55' })
  })
  it('handles compressed answer names and zero MAC (Samba)', () => {
    const buf = response([nameEntry('NAS', 0x00, false)], [0, 0, 0, 0, 0, 0], true)
    expect(parseNbstatResponse(buf)).toEqual({ name: 'NAS', workgroup: null, mac: null })
  })
  it('rejects queries, truncated and garbage packets', () => {
    expect(parseNbstatResponse(encodeNbstatQuery(1))).toBeNull()
    expect(parseNbstatResponse(Buffer.alloc(5))).toBeNull()
    const full = response([nameEntry('PC', 0x00, false)])
    expect(parseNbstatResponse(full.subarray(0, 60))).toBeNull()
    expect(parseNbstatResponse(Buffer.from('HTTP/1.1 200 OK\r\n\r\n'))).toBeNull()
  })
})
