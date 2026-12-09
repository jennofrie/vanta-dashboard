import { describe, it, expect } from 'vitest'
import { parseMacDhcp, parseNmcliDhcp, parseWindowsDhcp } from './dhcp'

describe('DHCP server parsing', () => {
  it('macOS ipconfig', () => {
    expect(parseMacDhcp('192.168.1.1\n')).toBe('192.168.1.1')
    expect(parseMacDhcp('')).toBeNull()
  })
  it('Linux nmcli', () => {
    const out = 'DHCP4.OPTION[1]:broadcast_address = 192.168.1.255\nDHCP4.OPTION[4]:dhcp_server_identifier = 192.168.1.1\nDHCP4.OPTION[5]:domain_name_servers = 1.1.1.1\n'
    expect(parseNmcliDhcp(out)).toBe('192.168.1.1')
    expect(parseNmcliDhcp('nothing')).toBeNull()
  })
  it('Windows CIM JSON picks the adapter holding our address', () => {
    const json = JSON.stringify([{ DHCPServer: '10.0.0.1', IPAddress: ['10.0.0.5'] }, { DHCPServer: '192.168.1.1', IPAddress: ['192.168.1.23', 'fe80::1'] }])
    expect(parseWindowsDhcp(json, '192.168.1.23')).toBe('192.168.1.1')
    expect(parseWindowsDhcp(JSON.stringify({ DHCPServer: '192.168.1.1', IPAddress: '192.168.1.23' }), '192.168.1.23')).toBe('192.168.1.1')
    expect(parseWindowsDhcp('not json', '1.2.3.4')).toBeNull()
  })
})
