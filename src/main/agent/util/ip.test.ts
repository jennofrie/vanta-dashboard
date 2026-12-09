import { describe, it, expect } from 'vitest'
import {
  deriveSubnet, inSubnet, scopeTargets, normalizeMac, isUnicastMac, isPrivateMac,
  isPrivateIPv4, prefixFromNetmask, ipToInt, intToIp, isIPv4, MAX_SCOPE
} from './ip'

describe('ipv4 helpers', () => {
  it('round-trips ip <-> int', () => {
    expect(intToIp(ipToInt('192.168.1.254'))).toBe('192.168.1.254')
    expect(ipToInt('0.0.0.1')).toBe(1)
    expect(intToIp(0xffffffff)).toBe('255.255.255.255')
  })
  it('validates ipv4', () => {
    expect(isIPv4('10.0.0.1')).toBe(true)
    expect(isIPv4('256.0.0.1')).toBe(false)
    expect(isIPv4('10.0.0')).toBe(false)
    expect(isIPv4('fe80::1')).toBe(false)
  })
  it('derives CIDR from ip + netmask', () => {
    expect(deriveSubnet('10.0.0.42', '255.255.255.0')).toBe('10.0.0.0/24')
    expect(deriveSubnet('172.16.5.9', '255.255.252.0')).toBe('172.16.4.0/22')
  })
  it('rejects non-contiguous netmasks', () => {
    expect(() => prefixFromNetmask('255.0.255.0')).toThrow()
  })
  it('checks subnet membership', () => {
    expect(inSubnet('192.168.1.77', '192.168.1.0/24')).toBe(true)
    expect(inSubnet('192.168.2.1', '192.168.1.0/24')).toBe(false)
    expect(inSubnet('172.17.0.2', '192.168.1.0/24')).toBe(false) // docker bridge stays out of scope
    expect(inSubnet('nope', '192.168.1.0/24')).toBe(false)
  })
  it('classifies private ranges', () => {
    expect(isPrivateIPv4('192.168.0.1')).toBe(true)
    expect(isPrivateIPv4('172.20.0.1')).toBe(true)
    expect(isPrivateIPv4('8.8.8.8')).toBe(false)
    expect(isPrivateIPv4('1.1.1.1')).toBe(false)
  })
})

describe('scopeTargets (scope lock)', () => {
  it('enumerates a /24 minus network, broadcast and self', () => {
    const { cidr, targets } = scopeTargets('10.0.0.0/24', '10.0.0.42')
    expect(cidr).toBe('10.0.0.0/24')
    expect(targets).toHaveLength(253)
    expect(targets[0]).toBe('10.0.0.1')
    expect(targets.at(-1)).toBe('10.0.0.254')
    expect(targets).not.toContain('10.0.0.42')
    expect(targets).not.toContain('10.0.0.0')
    expect(targets).not.toContain('10.0.0.255')
  })
  it('narrows oversized subnets to the /22 around self', () => {
    const { cidr, targets } = scopeTargets('10.0.0.0/8', '10.20.30.40')
    expect(cidr).toBe('10.20.28.0/22')
    expect(targets.length).toBeLessThanOrEqual(MAX_SCOPE)
    expect(targets.every((t) => t.startsWith('10.20.'))).toBe(true)
  })
  it('yields nothing for point-to-point subnets', () => {
    expect(scopeTargets('10.0.0.0/31', '10.0.0.0').targets).toEqual([])
    expect(scopeTargets('10.0.0.5/32', '10.0.0.5').targets).toEqual([])
  })
})

describe('mac helpers', () => {
  it('normalizes the common formats', () => {
    expect(normalizeMac('9c:4f:2:ee:11:1')).toBe('9C:4F:02:EE:11:01')
    expect(normalizeMac('a4-b1-c2-d3-e4-f5')).toBe('A4:B1:C2:D3:E4:F5')
    expect(normalizeMac('a4b1.c2d3.e4f5')).toBe('A4:B1:C2:D3:E4:F5')
    expect(normalizeMac('a4b1c2d3e4f5')).toBe('A4:B1:C2:D3:E4:F5')
    expect(normalizeMac('(incomplete)')).toBeNull()
    expect(normalizeMac('')).toBeNull()
  })
  it('rejects broadcast, multicast and zero MACs', () => {
    expect(isUnicastMac('FF:FF:FF:FF:FF:FF')).toBe(false)
    expect(isUnicastMac('01:00:5E:00:00:FB')).toBe(false) // IPv4 multicast
    expect(isUnicastMac('33:33:00:00:00:01')).toBe(false) // IPv6 multicast
    expect(isUnicastMac('00:00:00:00:00:00')).toBe(false)
    expect(isUnicastMac('A4:B1:C2:D3:E4:F5')).toBe(true)
  })
  it('detects locally-administered (private) MACs', () => {
    expect(isPrivateMac('DA:A1:19:00:00:01')).toBe(true)
    expect(isPrivateMac('A4:B1:C2:D3:E4:F5')).toBe(false)
  })
})
