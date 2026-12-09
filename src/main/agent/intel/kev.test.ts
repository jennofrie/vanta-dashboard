import { describe, it, expect } from 'vitest'
import { enrichFindings, matchRouterAdvisories, parseKev } from './kev'
import { makeFinding } from '../testing/fixtures'

const FEED = {
  catalogVersion: '2026.12.09',
  dateReleased: '2026-12-09T16:00:00.000Z',
  vulnerabilities: [
    { cveID: 'CVE-2021-41773', vendorProject: 'Apache', product: 'HTTP Server', vulnerabilityName: 'Apache HTTP Server Path Traversal', dateAdded: '2021-11-03', dueDate: '2021-11-17', knownRansomwareCampaignUse: 'Known', requiredAction: 'Apply updates per vendor instructions.' },
    { cveID: 'CVE-2017-5521', vendorProject: 'NETGEAR', product: 'Multiple Routers R7000 R6400', vulnerabilityName: 'NETGEAR Authentication Bypass', dateAdded: '2022-03-25', dueDate: '2022-04-15', knownRansomwareCampaignUse: 'Unknown', requiredAction: 'Apply updates.' },
    { cveID: 'CVE-2023-0001', vendorProject: 'NETGEAR', product: 'Multiple Routers', vulnerabilityName: 'Generic', dateAdded: '2023-01-01', dueDate: '2023-02-01', knownRansomwareCampaignUse: 'Unknown', requiredAction: 'x' },
    { cveID: 'not-a-cve', vendorProject: 'x' },
    'garbage'
  ]
}

describe('KEV catalog', () => {
  it('parses entries and rejects other documents', () => {
    const k = parseKev(FEED)
    expect(k.version).toBe('2026.12.09')
    expect(Object.keys(k.entries)).toEqual(['CVE-2021-41773', 'CVE-2017-5521', 'CVE-2023-0001'])
    expect(k.entries['CVE-2021-41773']!.ransomware).toBe(true)
    expect(() => parseKev({ hello: 1 })).toThrow()
    expect(() => parseKev({ vulnerabilities: [] })).toThrow()
  })

  it('flags CVE findings only', () => {
    const k = parseKev(FEED)
    const out = enrichFindings([makeFinding('M', 'CVE-2021-41773', { category: 'cve' }), makeFinding('M', 'CVE-2024-6387', { category: 'cve' }), makeFinding('M', 'EXPOSURE-23')], k)
    expect(out[0]!.exploited?.cve).toBe('CVE-2021-41773')
    expect(out[1]!.exploited).toBeNull()
    expect(out[2]!.exploited).toBeUndefined()
    expect(enrichFindings(out, null)).toBe(out)
  })

  it('matches router models by vendor and model token, never vendor alone', () => {
    const k = parseKev(FEED)
    expect(matchRouterAdvisories({ friendlyName: 'Home', manufacturer: 'NETGEAR, Inc.', modelName: 'R7000', modelNumber: null }, k).map((a) => a.cve)).toEqual(['CVE-2017-5521'])
    expect(matchRouterAdvisories({ friendlyName: null, manufacturer: 'NETGEAR', modelName: 'RAX50', modelNumber: null }, k)).toEqual([])
    expect(matchRouterAdvisories({ friendlyName: null, manufacturer: 'TP-Link', modelName: 'R7000', modelNumber: null }, k)).toEqual([])
    expect(matchRouterAdvisories(null, k)).toEqual([])
  })
})
