import { describe, it, expect } from 'vitest'
import { lookupVendorIn, tidyVendor, lookupVendor } from './vendor'
import { cleanPtrName, pickLanResolver } from './rdns'
import { cleanMdnsHost, extractTxtHints } from './mdns'

describe('vendor lookup', () => {
  const table = {
    '001132': 'Synology Incorporated\nTaipei',
    '70B3D5': 'IEEE Registration Authority',
    '70B3D512': 'should not match (8 chars)',
    '70B3D51': 'MA-M Holder Ltd\nAddr',
    '70B3D5123': 'MA-S Holder GmbH\nAddr'
  }
  it('prefers the longest registry prefix', () => {
    expect(lookupVendorIn(table, '70:B3:D5:12:34:56')).toBe('MA-S Holder')
    expect(lookupVendorIn(table, '70:B3:D5:1F:00:00')).toBe('MA-M Holder')
    expect(lookupVendorIn(table, '70:B3:D5:FF:00:00')).toBe('IEEE Registration Authority')
    expect(lookupVendorIn(table, '00:11:32:AA:BB:CC')).toBe('Synology Incorporated')
    expect(lookupVendorIn(table, 'FF:FF:FF:00:00:00')).toBeNull()
  })
  it('tidies shouty names and corporate suffixes', () => {
    expect(tidyVendor('Apple, Inc.')).toBe('Apple')
    expect(tidyVendor('SAMSUNG ELECTRO-MECHANICS(THAILAND)')).toBe('Samsung Electro-Mechanics (Thailand)')
    expect(tidyVendor('Espressif Inc.')).toBe('Espressif')
    expect(tidyVendor('TP-LINK TECHNOLOGIES CO.,LTD.')).toBe('TP-Link Technologies')
  })
  it('loads the bundled IEEE database', () => {
    expect(lookupVendor('00:11:32:00:00:00')).toMatch(/synology/i)
  })
})

describe('reverse DNS policy', () => {
  it('only uses LAN resolvers (never leaks PTR queries to public DNS)', () => {
    expect(pickLanResolver(['192.168.1.1', '1.1.1.1'], '192.168.1.0/24')).toBe('192.168.1.1')
    expect(pickLanResolver(['10.0.0.53'], '192.168.1.0/24')).toBeNull() // e.g. VPN DNS: not the LAN
    expect(pickLanResolver(['8.8.8.8', '1.1.1.1'], '192.168.1.0/24')).toBeNull()
    expect(pickLanResolver(['127.0.0.53'], '192.168.1.0/24')).toBeNull()
  })
  it('cleans PTR names', () => {
    expect(cleanPtrName('nas.lan.')).toBe('nas')
    expect(cleanPtrName('Office-Printer.home.arpa')).toBe('Office-Printer')
    expect(cleanPtrName('192-168-1-5.isp.example')).toBeNull()
    expect(cleanPtrName('5.1.168.192.in-addr.arpa')).toBeNull()
  })
})

describe('mDNS hints', () => {
  it('extracts model and friendly names from TXT', () => {
    expect(extractTxtHints({ md: 'Chromecast Ultra', fn: 'Living Room TV', id: 'abc' })).toEqual({ models: ['Chromecast Ultra'], friendly: ['Living Room TV'] })
    expect(extractTxtHints({ model: 'MacBookPro18,3' }).models).toEqual(['MacBookPro18,3'])
    expect(extractTxtHints({ ty: 'HP LaserJet Pro M404', product: '(HP LaserJet)' }).models).toEqual(['HP LaserJet Pro M404', 'HP LaserJet'])
    expect(extractTxtHints(undefined)).toEqual({ models: [], friendly: [] })
  })
  it('cleans host names', () => {
    expect(cleanMdnsHost('Johns-MacBook-Pro.local.')).toBe('Johns-MacBook-Pro')
    expect(cleanMdnsHost('')).toBeNull()
  })
})
