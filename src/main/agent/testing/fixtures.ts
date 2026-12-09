// Test fixtures shared by agent unit/integration tests.
import type { Finding, Host, HostScan, OpenPort, ThreatEvent } from '@shared/types'

export function makeHost(mac: string, over: Partial<Host> = {}): Host {
  return {
    mac,
    ip: '192.168.1.10',
    hostname: null,
    hostnameSource: null,
    customName: null,
    vendor: null,
    privateMac: false,
    deviceClass: 'unknown',
    classConfidence: 0,
    classEvidence: [],
    model: null,
    os: null,
    services: [],
    online: true,
    latencyMs: 3,
    missedSweeps: 0,
    firstSeen: 1_000,
    lastSeen: 1_000,
    trusted: false,
    notes: '',
    isGateway: false,
    isSelf: false,
    networkId: 'NET',
    ...over
  }
}

export function makePort(port: number, over: Partial<OpenPort> = {}): OpenPort {
  return { port, service: null, product: null, version: null, banner: null, cpe: [], tls: null, ...over }
}

export function makeFinding(mac: string, id: string, over: Partial<Finding> = {}): Finding {
  const port = over.port ?? null
  return {
    key: `${mac}|${id}|${port ?? '-'}`,
    id,
    category: 'exposure',
    title: id,
    severity: 'Medium',
    score: 5,
    system: 'host',
    patch: 'Harden',
    mac,
    ip: '192.168.1.10',
    port,
    description: '',
    remediation: '',
    evidence: '',
    references: [],
    firstSeen: 1_000,
    lastSeen: 1_000,
    ...over
  }
}

export function makeHostScan(mac: string, over: Partial<HostScan> = {}): HostScan {
  return {
    mac,
    ip: '192.168.1.10',
    scannedAt: 1_000,
    openPorts: [],
    findingKeys: [],
    worstSeverity: null,
    securityScore: 100,
    ...over
  }
}

export function makeEvent(id: string, over: Partial<ThreatEvent> = {}): ThreatEvent {
  return {
    id,
    ts: 1_000,
    rule: 'NEW_DEVICE',
    fingerprint: `NEW_DEVICE|${id}`,
    sev: 'Medium',
    source: '192.168.1.10',
    title: 'New device joined the network',
    desc: '',
    region: 'LAN',
    hostMac: null,
    status: 'open',
    resolvedAt: null,
    ...over
  }
}
