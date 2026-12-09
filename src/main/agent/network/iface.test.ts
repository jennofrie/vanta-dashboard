import { describe, it, expect } from 'vitest'
import type os from 'node:os'
import { parseResolvConf, selectInterface } from './iface'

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
    expect(selectInterface(ifaces, '10.8.0.1')!.name).toBe('utun3')
  })
  it('falls back to a physical-looking interface without a gateway', () => {
    expect(selectInterface(ifaces, null)!.name).toBe('en0')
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
