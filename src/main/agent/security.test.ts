import { describe, it, expect } from 'vitest'
import { isAllowedExternalUrl, isDevServerUrl, isTrustedSender } from './security'
import { CVE_RULES } from './scan/cveRules'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'

describe('isTrustedSender', () => {
  it('accepts only the bundled renderer, or the dev server in dev', () => {
    expect(isTrustedSender('file:///Applications/VANTA.app/Contents/Resources/app.asar/out/renderer/index.html', undefined)).toBe(true)
    expect(isTrustedSender('file:///C:/Program%20Files/VANTA/resources/app.asar/out/renderer/index.html#/alerts', undefined)).toBe(true)
    expect(isTrustedSender('file:///tmp/evil.html', undefined)).toBe(false)
    expect(isTrustedSender('https://example.com/renderer/index.html', undefined)).toBe(false)
    expect(isTrustedSender('http://localhost:5173/', 'http://localhost:5173')).toBe(true)
    expect(isTrustedSender('http://localhost:5174/', 'http://localhost:5173')).toBe(false)
    expect(isTrustedSender('http://localhost:5173/', undefined)).toBe(false)
    expect(isTrustedSender('', 'http://localhost:5173')).toBe(false)
  })
})

describe('external links', () => {
  it('opens only https documentation hosts', () => {
    expect(isAllowedExternalUrl('https://nvd.nist.gov/vuln/detail/CVE-2024-6387')).toBe(true)
    expect(isAllowedExternalUrl('https://redis.io/docs/latest/')).toBe(true)
    expect(isAllowedExternalUrl('http://nvd.nist.gov/x')).toBe(false)
    expect(isAllowedExternalUrl('https://nvd.nist.gov.evil.tld/x')).toBe(false)
    expect(isAllowedExternalUrl('https://user:pw@nvd.nist.gov/x')).toBe(false)
    expect(isAllowedExternalUrl('https://nvd.nist.gov:8443/x')).toBe(false)
    expect(isAllowedExternalUrl('https://evil.example/')).toBe(false)
    expect(isAllowedExternalUrl('file:///etc/passwd')).toBe(false)
    expect(isAllowedExternalUrl('not a url')).toBe(false)
  })
  it('allowlist covers every reference URL the scan engine can emit', () => {
    const dir = join(import.meta.dirname, 'scan')
    const urls = readdirSync(dir).filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts'))
      .flatMap((f) => readFileSync(join(dir, f), 'utf8').match(/https:\/\/[^'`\s)]+/g) ?? [])
      .map((u) => u.replace(/\$\{[^}]*$/, 'X'))
    expect(urls.length).toBeGreaterThan(3)
    for (const u of urls) expect(isAllowedExternalUrl(u), u).toBe(true)
    for (const r of CVE_RULES) expect(isAllowedExternalUrl(`https://nvd.nist.gov/vuln/detail/${r.id}`)).toBe(true)
  })
  it('dev navigation requires the exact dev-server origin', () => {
    expect(isDevServerUrl('http://localhost:5173/#/x', 'http://localhost:5173')).toBe(true)
    expect(isDevServerUrl('http://localhost:5173.evil.tld/', 'http://localhost:5173')).toBe(false)
    expect(isDevServerUrl('http://localhost:5173/', undefined)).toBe(false)
  })
})
