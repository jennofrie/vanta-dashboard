import { describe, it, expect } from 'vitest'
import { filterNeighbors, parseArpBsd, parseArpWindows, parseIpNeigh, parseProcNetArp } from './neighbors'

const IP_NEIGH = `192.168.1.1 dev wlan0 lladdr 9c:4f:02:ee:11:01 router REACHABLE
192.168.1.20 dev wlan0 lladdr a4:b1:c2:d3:e4:f5 STALE
192.168.1.21 dev wlan0  FAILED
192.168.1.22 dev wlan0  INCOMPLETE
192.168.1.23 dev wlan0 lladdr de:ad:be:ef:00:01 DELAY
`

const PROC_ARP = `IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         9c:4f:02:ee:11:01     *        eth0
192.168.1.50     0x1         0x0         00:00:00:00:00:00     *        eth0
172.17.0.2       0x1         0x2         02:42:ac:11:00:02     *        docker0
`

const MAC_ARP = `? (192.168.1.1) at 9c:4f:2:ee:11:1 on en0 ifscope [ethernet]
? (192.168.1.7) at (incomplete) on en0 ifscope [ethernet]
nas.lan (192.168.1.30) at 0:11:32:aa:bb:cc on en0 ifscope [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
`

const WIN_ARP = `
Interface: 192.168.1.23 --- 0xb
  Internet Address      Physical Address      Type
  192.168.1.1           9c-4f-02-ee-11-01     dynamic
  192.168.1.30          00-11-32-aa-bb-cc     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static

Schnittstelle: 10.8.0.2 --- 0x10
  Internetadresse       Physische Adresse     Typ
  10.8.0.1              00-ff-aa-bb-cc-dd     dynamisch
`

describe('neighbor table parsers', () => {
  it('parses iproute2 output with states and skips failed entries', () => {
    const n = parseIpNeigh(IP_NEIGH)
    expect(n.map((x) => x.ip)).toEqual(['192.168.1.1', '192.168.1.20', '192.168.1.23'])
    expect(n[0]).toMatchObject({ mac: '9C:4F:02:EE:11:01', state: 'reachable', iface: 'wlan0' })
    expect(n[1]!.state).toBe('stale')
  })
  it('parses /proc/net/arp and skips incomplete entries', () => {
    const n = parseProcNetArp(PROC_ARP)
    expect(n.map((x) => x.ip)).toEqual(['192.168.1.1', '172.17.0.2'])
  })
  it('parses macOS arp -an including zero-stripped octets', () => {
    const n = parseArpBsd(MAC_ARP)
    expect(n.find((x) => x.ip === '192.168.1.1')!.mac).toBe('9C:4F:02:EE:11:01')
    expect(n.find((x) => x.ip === '192.168.1.30')!.mac).toBe('00:11:32:AA:BB:CC')
    expect(n.some((x) => x.ip === '192.168.1.7')).toBe(false)
  })
  it('parses Windows arp -a in any locale (previously broken)', () => {
    const n = parseArpWindows(WIN_ARP)
    expect(n.find((x) => x.ip === '192.168.1.1')).toMatchObject({ mac: '9C:4F:02:EE:11:01', iface: '192.168.1.23' })
    expect(n.find((x) => x.ip === '10.8.0.1')!.iface).toBe('10.8.0.2')
  })
})

describe('filterNeighbors (scope lock)', () => {
  it('keeps only unicast in-subnet entries', () => {
    const all = [...parseArpBsd(MAC_ARP), ...parseProcNetArp(PROC_ARP), ...parseArpWindows(WIN_ARP)]
    const kept = filterNeighbors(all, '192.168.1.0/24')
    const ips = kept.map((n) => n.ip).sort()
    expect(ips).toEqual(['192.168.1.1', '192.168.1.30'])
  })
  it('prefers a reachable entry for duplicate IPs', () => {
    const kept = filterNeighbors(
      [
        { ip: '192.168.1.5', mac: 'AA:00:00:00:00:01', iface: null, state: 'stale' },
        { ip: '192.168.1.5', mac: 'AA:00:00:00:00:01', iface: null, state: 'reachable' }
      ],
      '192.168.1.0/24'
    )
    expect(kept).toHaveLength(1)
    expect(kept[0]!.state).toBe('reachable')
  })
})
