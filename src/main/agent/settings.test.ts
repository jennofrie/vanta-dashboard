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

describe('1.1 settings', () => {
  it('validates integration URLs and keeps the previous value on garbage', () => {
    const s = mergeSettings(DEFAULT_SETTINGS, { integrations: { webhookUrl: 'https://hooks.example/x', ntfyUrl: 'ftp://nope' } })
    expect(s.integrations.webhookUrl).toBe('https://hooks.example/x')
    expect(s.integrations.ntfyUrl).toBe('')
    expect(mergeSettings(s, { integrations: { webhookUrl: 'javascript:alert(1)' } }).integrations.webhookUrl).toBe('https://hooks.example/x')
    expect(mergeSettings(s, { integrations: { webhookUrl: 'https://user:pw@host/x' } }).integrations.webhookUrl).toBe('https://hooks.example/x')
    expect(mergeSettings(s, { integrations: { webhookUrl: '' } }).integrations.webhookUrl).toBe('')
    expect(mergeSettings(s, { integrations: { webhookSecret: 'x'.repeat(201) } }).integrations.webhookSecret).toBe('')
  })

  it('sanitises canary ports and ignored MACs', () => {
    const s = mergeSettings(DEFAULT_SETTINGS, { canary: { enabled: true, ports: [80, 2323, 2323, 70000, 8082, 1.5], ignoreMacs: ['AA:BB:CC:DD:EE:FF', 'nope'] } })
    expect(s.canary.enabled).toBe(true)
    expect(s.canary.ports).toEqual([2323, 8082])
    expect(s.canary.ignoreMacs).toEqual(['AA:BB:CC:DD:EE:FF'])
    expect(mergeSettings(s, { canary: { ports: [22] } }).canary.ports).toEqual([2323, 8082])
  })

  it('clamps the edge interval and defaults new sections for old stored settings', () => {
    expect(mergeSettings(DEFAULT_SETTINGS, { edge: { intervalMin: 1 } }).edge.intervalMin).toBe(5)
    const legacy = sanitizeSettings({ sweepIntervalSec: 60 })
    expect(legacy.edge).toEqual(DEFAULT_SETTINGS.edge)
    expect(legacy.background.runInBackground).toBe(false)
  })
})
