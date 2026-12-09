import { describe, it, expect } from 'vitest'
import { isTrustedSender } from './security'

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
