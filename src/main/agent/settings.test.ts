import { describe, it, expect } from 'vitest'
import { DEFAULT_SETTINGS } from '@shared/types'
import { mergeSettings, sanitizeSettings } from './settings'

describe('settings sanitizer', () => {
  it('returns defaults for garbage input', () => {
    expect(sanitizeSettings(null)).toEqual(DEFAULT_SETTINGS)
    expect(sanitizeSettings('x')).toEqual(DEFAULT_SETTINGS)
    expect(sanitizeSettings([1, 2])).toEqual(DEFAULT_SETTINGS)
  })
  it('clamps numbers into range', () => {
    const s = mergeSettings(DEFAULT_SETTINGS, { sweepIntervalSec: 1, retentionDays: 99999, offlineAfterMissedSweeps: 0 })
    expect(s.sweepIntervalSec).toBe(20)
    expect(s.retentionDays).toBe(3650)
    expect(s.offlineAfterMissedSweeps).toBe(1)
  })
  it('auto-scan is either off or at least 15 minutes', () => {
    expect(mergeSettings(DEFAULT_SETTINGS, { autoScanIntervalMin: 5 }).autoScanIntervalMin).toBe(15)
    expect(mergeSettings(DEFAULT_SETTINGS, { autoScanIntervalMin: 0 }).autoScanIntervalMin).toBe(0)
    expect(mergeSettings(DEFAULT_SETTINGS, { autoScanIntervalMin: 360 }).autoScanIntervalMin).toBe(360)
  })
  it('rejects invalid enums and wrong types', () => {
    const s = mergeSettings(DEFAULT_SETTINGS, {
      scanProfile: 'nuclear', useNmap: 'yes', notifications: { minSeverity: 'Apocalyptic', enabled: false }
    })
    expect(s.scanProfile).toBe('standard')
    expect(s.useNmap).toBe(true)
    expect(s.notifications).toEqual({ enabled: false, minSeverity: 'High' })
  })
  it('applies a partial nested patch without dropping siblings', () => {
    const s = mergeSettings(DEFAULT_SETTINGS, { discovery: { ssdp: false } })
    expect(s.discovery).toEqual({ netbios: true, mdns: true, ssdp: false, reverseDns: true })
  })
  it('drops unknown keys', () => {
    const s = mergeSettings(DEFAULT_SETTINGS, { evil: true } as unknown) as unknown as Record<string, unknown>
    expect('evil' in s).toBe(false)
  })
})
