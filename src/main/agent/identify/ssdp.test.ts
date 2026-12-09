import { describe, it, expect } from 'vitest'
import { fetchDescription, isSafeDescriptionUrl, parseDeviceDescription, parseSsdpMessage } from './ssdp'

describe('SSDP parsing', () => {
  it('parses an M-SEARCH response', () => {
    const h = parseSsdpMessage(
      'HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nLOCATION: http://192.168.1.40:8060/\r\nSERVER: Roku/12.5.0 UPnP/1.0 Roku/12.5.0\r\nST: roku:ecp\r\nUSN: uuid:roku:ecp:X\r\n\r\n'
    )
    expect(h).toMatchObject({ location: 'http://192.168.1.40:8060/', server: 'Roku/12.5.0 UPnP/1.0 Roku/12.5.0', st: 'roku:ecp' })
  })
  it('accepts NOTIFY and rejects other messages', () => {
    expect(parseSsdpMessage('NOTIFY * HTTP/1.1\r\nNT: upnp:rootdevice\r\n')).toEqual({ nt: 'upnp:rootdevice' })
    expect(parseSsdpMessage('M-SEARCH * HTTP/1.1\r\n')).toBeNull()
    expect(parseSsdpMessage('garbage')).toBeNull()
  })
})

describe('UPnP description parsing', () => {
  const xml = `<?xml version="1.0"?>
  <root xmlns="urn:schemas-upnp-org:device-1-0">
    <device>
      <deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>
      <friendlyName>Living Room &amp; Den TV</friendlyName>
      <manufacturer>Samsung Electronics</manufacturer>
      <modelName>QN65Q80C</modelName>
      <deviceList>
        <device><friendlyName>SUB DEVICE</friendlyName><modelName>sub</modelName></device>
      </deviceList>
    </device>
  </root>`
  it('extracts root-device fields and decodes entities', () => {
    expect(parseDeviceDescription(xml)).toEqual({
      friendlyName: 'Living Room & Den TV',
      manufacturer: 'Samsung Electronics',
      modelName: 'QN65Q80C',
      modelNumber: null,
      deviceType: 'urn:schemas-upnp-org:device:MediaRenderer:1'
    })
  })
  it('returns null without a device element', () => {
    expect(parseDeviceDescription('<root/>')).toBeNull()
  })
})

describe('isSafeDescriptionUrl (no SSRF / egress)', () => {
  it('only allows http back to the responding in-scope device', () => {
    expect(isSafeDescriptionUrl('http://192.168.1.40:8060/desc.xml', '192.168.1.40', '192.168.1.0/24')).toBe(true)
    expect(isSafeDescriptionUrl('http://192.168.1.41:8060/', '192.168.1.40', '192.168.1.0/24')).toBe(false)
    expect(isSafeDescriptionUrl('http://8.8.8.8/', '8.8.8.8', '192.168.1.0/24')).toBe(false)
    expect(isSafeDescriptionUrl('https://192.168.1.40/', '192.168.1.40', '192.168.1.0/24')).toBe(false)
    expect(isSafeDescriptionUrl('file:///etc/passwd', '192.168.1.40', '192.168.1.0/24')).toBe(false)
    expect(isSafeDescriptionUrl('not a url', '192.168.1.40', '192.168.1.0/24')).toBe(false)
  })
})

describe('fetchDescription deadline', () => {
  it('gives up on a device that trickles its description forever', async () => {
    const http = await import('node:http')
    const server = http.createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/xml' })
      const t = setInterval(() => res.write('<'), 100) // never idle long enough for the socket timeout
      res.on('close', () => clearInterval(t))
    })
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r))
    const { port } = server.address() as { port: number }
    const t0 = Date.now()
    const out = await fetchDescription(`http://127.0.0.1:${port}/desc.xml`, 600)
    expect(out).toBeNull()
    expect(Date.now() - t0).toBeLessThan(2000)
    server.closeAllConnections()
    await new Promise((r) => server.close(r))
  })
})
