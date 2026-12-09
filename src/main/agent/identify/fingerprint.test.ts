import { describe, it, expect } from 'vitest'
import { fingerprint, type FingerprintInput } from './fingerprint'
import { labelsFor, STATIONARY_CLASSES, zoneFor } from './labels'

const base: FingerprintInput = {
  isGateway: false, isSelf: false, vendor: null, privateMac: false, hostname: null,
  netbiosName: null, mdnsServices: [], models: [], ssdp: null, openPorts: []
}
const fp = (over: Partial<FingerprintInput>) => fingerprint({ ...base, ...over })

describe('fingerprint classifier', () => {
  it('gateway and self are definitive', () => {
    expect(fp({ isGateway: true })).toMatchObject({ deviceClass: 'router', confidence: 1 })
    expect(fp({ isSelf: true })).toMatchObject({ deviceClass: 'computer', confidence: 1 })
  })
  it('returns unknown with zero confidence and no evidence', () => {
    expect(fp({})).toEqual({ deviceClass: 'unknown', confidence: 0, evidence: [], os: null })
  })
  it('Apple model ids beat the ambiguous Apple vendor', () => {
    const r = fp({ vendor: 'Apple', models: ['MacBookPro18,3'], mdnsServices: ['_companion-link._tcp'] })
    expect(r.deviceClass).toBe('computer')
    expect(r.os).toBe('macOS')
    expect(fp({ vendor: 'Apple', models: ['iPad13,4'] }).deviceClass).toBe('tablet')
    expect(fp({ vendor: 'Apple', models: ['AppleTV14,1'] })).toMatchObject({ deviceClass: 'tv', os: 'tvOS' })
  })
  it('classifies printers from mDNS + ports', () => {
    const r = fp({ vendor: 'HP', mdnsServices: ['_ipp._tcp', '_pdl-datastream._tcp'], openPorts: [9100, 631] })
    expect(r.deviceClass).toBe('printer')
    expect(r.confidence).toBeGreaterThan(0.7)
    expect(r.evidence[0]).toMatch(/printer/)
  })
  it('classifies cameras, NAS, consoles and TVs from mixed weak signals', () => {
    expect(fp({ vendor: 'Hikvision Digital Technology', openPorts: [554, 80] }).deviceClass).toBe('camera')
    expect(fp({ vendor: 'Synology Incorporated', openPorts: [5000, 5001] }).deviceClass).toBe('nas')
    expect(fp({ vendor: 'Sony Interactive Entertainment' }).deviceClass).toBe('console')
    expect(fp({ ssdp: { server: 'Roku/12.5.0 UPnP/1.0', deviceType: null, manufacturer: 'Roku', types: ['roku:ecp'] } }).deviceClass).toBe('tv')
    expect(fp({ mdnsServices: ['_googlecast._tcp'], models: ['Chromecast Ultra'] }).deviceClass).toBe('tv')
  })
  it('recognizes IoT modules and Windows PCs', () => {
    expect(fp({ vendor: 'Espressif', hostname: 'esp-kitchen-plug' }).deviceClass).toBe('iot')
    const pc = fp({ netbiosName: 'DESKTOP-7QK2', openPorts: [445, 139, 3389] })
    expect(pc.deviceClass).toBe('computer')
  })
  it('falls back to phone for an otherwise-silent private MAC', () => {
    expect(fp({ privateMac: true })).toMatchObject({ deviceClass: 'phone' })
  })
  it('confidence reflects ambiguity', () => {
    const clear = fp({ mdnsServices: ['_ipp._tcp'], openPorts: [9100], hostname: 'office-printer' })
    const vague = fp({ vendor: 'Murata Manufacturing' })
    expect(clear.confidence).toBeGreaterThan(vague.confidence)
  })
})

describe('labels', () => {
  it('maps every class to an icon/type/role', () => {
    expect(labelsFor('nas')).toEqual({ ico: 'disk', type: 'Storage', role: 'Server' })
    expect(labelsFor('unknown', true).role).toBe('Gateway')
  })
  it('defines stationary classes and zones', () => {
    expect(STATIONARY_CLASSES.has('phone')).toBe(false)
    expect(STATIONARY_CLASSES.has('camera')).toBe(true)
    expect(zoneFor('camera', false)).toBe('IoT')
    expect(zoneFor('unknown', true)).toBe('Gateway')
  })
})
