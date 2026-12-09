import { describe, it, expect } from 'vitest'
import { compareVersions, inRange, tokenize } from './version'

describe('compareVersions', () => {
  it('tokenizes banner versions', () => {
    expect(tokenize('9.6p1')).toEqual([9, 6, 'p', 1])
    expect(tokenize('2016.74')).toEqual([2016, 74])
  })
  it('orders OpenSSH portable versions', () => {
    expect(compareVersions('9.6p1', '9.8p1')).toBeLessThan(0)
    expect(compareVersions('9.8p1', '9.8p1')).toBe(0)
    expect(compareVersions('8.5p1', '8.4p1')).toBeGreaterThan(0)
    expect(compareVersions('9.10p1', '9.9p1')).toBeGreaterThan(0)
  })
  it('handles letter suffixes and missing segments', () => {
    expect(compareVersions('1.3.5', '1.3.5a')).toBeLessThan(0)
    expect(compareVersions('1.3.5b', '1.3.5a')).toBeGreaterThan(0)
    expect(compareVersions('2.4', '2.4.0')).toBeLessThan(0)
    expect(compareVersions('2.4.49', '2.4.50')).toBeLessThan(0)
  })
})

describe('inRange', () => {
  it('supports gte/lt/eq', () => {
    expect(inRange('9.6p1', { gte: '8.5p1', lt: '9.8p1' })).toBe(true)
    expect(inRange('9.8p1', { gte: '8.5p1', lt: '9.8p1' })).toBe(false)
    expect(inRange('8.4p1', { gte: '8.5p1', lt: '9.8p1' })).toBe(false)
    expect(inRange('2.3.4', { eq: '2.3.4' })).toBe(true)
    expect(inRange('2.3.5', { eq: '2.3.4' })).toBe(false)
  })
  it('an empty range matches nothing', () => {
    expect(inRange('1.0', {})).toBe(false)
  })
})
