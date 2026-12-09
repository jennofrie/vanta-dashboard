import { describe, it, expect } from 'vitest'
import type os from 'node:os'
import { parseResolvConf, selectInterface, parseProcNetRoute, interfaceStillActive } from './iface'

const v4 = (address: string, netmask = '255.255.255.0', mac = 'a4:b1:c2:d3:e4:f5', internal = false): os.NetworkInterfaceInfo => ({
  address, netmask, family: 'IPv4', mac, internal, cidr: null
})

describe('selectInterface', () => {
  const ifaces = {
    lo: [v4('127.0.0.1', '255.0.0.0', '00:00:00:00:00:00', true)],
    docker0: [v4('172.17.0.1', '255.255.0.0', '02:42:00:00:00:01')],
    en0: [v4('192.168.1.23')],
    utun3: [v4('10.8.0.2', '255.255.255.0', '00:00:00:00:00:00')]
  }
  it('picks the interface that routes to the gateway', () => {
    expect(selectInterface(ifaces, '192.168.1.1')).toMatchObject({ name: 'en0', cidr: '192.168.1.0/24', mac: 'A4:B1:C2:D3:E4:F5' })
    // full-tunnel VPN: the default gateway is inside the tunnel, but the LAN is still en0
    expect(selectInterface(ifaces, '10.8.0.1')!.name).toBe('en0')
  })
  it('falls back to a physical-looking interface without a gateway', () => {
    expect(selectInterface(ifaces, null)!.name).toBe('en0')
  })
  it('never selects tunnels, VPN or VM adapters (including Windows adapter names)', () => {
    const win = {
      'WireGuard Tunnel': [v4('10.66.0.2')], 'vEthernet (WSL)': [v4('172.20.0.1', '255.255.240.0')],
      'OpenVPN TAP-Windows6': [v4('10.8.0.6')], 'Wi-Fi': [v4('192.168.0.14')]
    }
    expect(selectInterface(win, '10.66.0.1')!.name).toBe('Wi-Fi')
    expect(selectInterface({ wg0: [v4('10.66.0.2')], docker0: [v4('172.17.0.1', '255.255.0.0')] }, '10.66.0.1')).toBeNull()
    expect(selectInterface({ 'Local Area Connection': [v4('192.168.2.7')], lo0: [v4('127.0.0.2')] }, '192.168.2.1')!.name).toBe('Local Area Connection')
  })
  it('ignores link-local and internal addresses', () => {
    expect(selectInterface({ lo: ifaces.lo, en5: [v4('169.254.10.2', '255.255.0.0')] }, null)).toBeNull()
  })
})

describe('parseResolvConf', () => {
  it('extracts IPv4 nameservers', () => {
    expect(parseResolvConf('# comment\nnameserver 192.168.1.1\nnameserver fe80::1\nsearch lan\nnameserver 1.1.1.1')).toEqual(['192.168.1.1', '1.1.1.1'])
  })
})

describe('parseProcNetRoute', () => {
  const header = 'Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT'
  it('decodes the little-endian default gateway', () => {
    const t = `${header}\neth0\t00000000\t010200C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\neth0\t000200C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n`
    expect(parseProcNetRoute(t)).toBe('192.0.2.1')
  })
  it('prefers the lowest metric and skips down or gateway-less routes', () => {
    const t = [header,
      'wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0',
      'eth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0',
      'tun0\t00000000\t0101A8C0\t0002\t0\t0\t0\t00000000\t0\t0\t0',
      'eth1\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0'].join('\n')
    expect(parseProcNetRoute(t)).toBe('10.0.0.1')
  })
  it('returns null when there is no default route', () => {
    expect(parseProcNetRoute(header + '\n')).toBeNull()
    expect(parseProcNetRoute('')).toBeNull()
  })
})

describe('interfaceStillActive', () => {
  it('requires the same address and netmask on a non-internal IPv4 interface', () => {
    const ifaces = { en0: [v4('192.168.1.23')], lo: [v4('127.0.0.1', '255.0.0.0', '00:00:00:00:00:00', true)] }
    expect(interfaceStillActive(ifaces, '192.168.1.23', '255.255.255.0')).toBe(true)
    expect(interfaceStillActive(ifaces, '192.168.1.23', '255.255.0.0')).toBe(false)
    expect(interfaceStillActive(ifaces, '10.0.0.5', '255.255.255.0')).toBe(false)
    expect(interfaceStillActive(ifaces, '127.0.0.1', '255.0.0.0')).toBe(false)
    expect(interfaceStillActive({}, '192.168.1.23', '255.255.255.0')).toBe(false)
  })
})
