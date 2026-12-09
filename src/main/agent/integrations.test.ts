import { describe, it, expect } from 'vitest'
import { createHmac } from 'node:crypto'
import { forwardable, ntfyDelivery, signBody, webhookDelivery } from './integrations'
import { makeEvent } from './testing/fixtures'
import type { NetworkInfo } from '@shared/types'

const network = { cidr: '192.168.1.0/24', ssid: 'Home', gatewayIp: '192.168.1.1' } as NetworkInfo

describe('integrations', () => {
  it('signs webhook bodies with HMAC-SHA256', () => {
    const d = webhookDelivery('https://hooks.example/x', 's3cret', [makeEvent('e1', { sev: 'High', title: 'New device' })], network, '1.1.0')
    const expected = 'sha256=' + createHmac('sha256', 's3cret').update(d.body).digest('hex')
    expect(d.headers['X-Vanta-Signature']).toBe(expected)
    expect(signBody(d.body, 's3cret')).toBe(expected)
    const body = JSON.parse(d.body)
    expect(body.events[0]).toMatchObject({ severity: 'High', title: 'New device' })
    expect(webhookDelivery('https://h/x', '', [makeEvent('e1')], network, '1').headers['X-Vanta-Signature']).toBeUndefined()
  })

  it('builds an ntfy message with ASCII-only headers, worst event first', () => {
    const d = ntfyDelivery('https://ntfy.sh/t', [makeEvent('a', { sev: 'Medium', title: 'meh' }), makeEvent('b', { sev: 'Critical', title: 'Gateway “spoofed” — now' })])
    expect(d.headers.Priority).toBe('urgent')
    expect(d.headers.Title).toBe('VANTA Critical: Gateway spoofed  now')
    expect(d.body).toContain('+1 more alert')
  })

  it('forwards only open events at the threshold', () => {
    const evs = [makeEvent('a', { sev: 'Low' }), makeEvent('b', { sev: 'High' }), makeEvent('c', { sev: 'Critical', status: 'resolved' })]
    expect(forwardable(evs, 'High').map((e) => e.id)).toEqual(['b'])
  })
})
