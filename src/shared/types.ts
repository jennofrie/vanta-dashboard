// Shared domain + IPC contract for the VANTA agent (main) and UI (renderer).
// Anything that crosses the process boundary must be typed here.

export const SEVERITIES = ['Critical', 'High', 'Medium', 'Low'] as const
export type Severity = (typeof SEVERITIES)[number]

export const SEVERITY_RANK: Record<Severity, number> = { Critical: 4, High: 3, Medium: 2, Low: 1 }

export type NodeState = 'ok' | 'warn' | 'red' | 'blue'

// ---------------------------------------------------------------------------
// Legacy prototype shapes (kept: the locked UI components are typed against them)
// ---------------------------------------------------------------------------

export interface ForecastPoint {
  d: string
  /** Epoch ms of the bucket start (used for tooltips). */
  ts: number
  actual: number
  predicted: number
  conf: number
}

export interface NetworkNode {
  id: string
  x: number
  y: number
  label: string
  ico: string
  state: NodeState
  meta: string
  /** 0–100 host risk (100 = worst); drives the Heatmap mode. */
  risk: number
  kind: 'host' | 'gateway' | 'self' | 'wan'
}

export type NetworkEdge = [string, string]

export interface TopologyGraph {
  nodes: NetworkNode[]
  edges: NetworkEdge[]
}

// ---------------------------------------------------------------------------
// Devices
// ---------------------------------------------------------------------------

export const DEVICE_CLASSES = [
  'router', 'server', 'computer', 'phone', 'tablet', 'tv', 'camera', 'speaker',
  'watch', 'printer', 'nas', 'console', 'iot', 'unknown'
] as const
export type DeviceClass = (typeof DEVICE_CLASSES)[number]

export type NameSource = 'user' | 'mdns' | 'netbios' | 'ssdp' | 'dns' | 'arp' | 'self'

/** Agent-side persisted host record (keyed by normalized MAC). */
export interface Host {
  mac: string
  ip: string
  hostname: string | null
  hostnameSource: NameSource | null
  customName: string | null
  vendor: string | null
  privateMac: boolean
  deviceClass: DeviceClass
  classConfidence: number
  classEvidence: string[]
  model: string | null
  os: string | null
  services: string[]
  online: boolean
  latencyMs: number | null
  missedSweeps: number
  firstSeen: number
  lastSeen: number
  trusted: boolean
  notes: string
  isGateway: boolean
  isSelf: boolean
  /** Network fingerprint (gateway MAC, else CIDR+gateway IP) the host was last seen on. */
  networkId: string | null
}

/** UI projection of a Host. The first 9 fields are the original design shape. */
export interface Device {
  name: string
  type: string
  ico: string
  mac: string
  ip: string
  online: boolean
  /** Reachability score 0–100 derived from latency (honest substitution for Wi-Fi RSSI). */
  signal: number
  role: string
  vendor?: string
  deviceClass: DeviceClass
  hostname: string | null
  customName: string | null
  privateMac: boolean
  model: string | null
  os: string | null
  classConfidence: number
  classEvidence: string[]
  services: string[]
  latencyMs: number | null
  firstSeen: number
  lastSeen: number
  trusted: boolean
  notes: string
  isGateway: boolean
  isSelf: boolean
  /** Online share of the last 24h, 0–100, or null when not enough history. */
  uptime24h: number | null
  /** Security score 0–100 (100 = clean) from the latest scan, null if never scanned. */
  securityScore: number | null
  worstSeverity: Severity | null
  openFindings: number
}

export interface DeviceUpdate {
  customName?: string | null
  trusted?: boolean
  notes?: string
}

export interface PresenceSession {
  start: number
  end: number | null
}

// ---------------------------------------------------------------------------
// Network / runtime status
// ---------------------------------------------------------------------------

export interface NetworkInfo {
  iface: string | null
  ip: string | null
  mac: string | null
  netmask: string | null
  cidr: string | null
  gatewayIp: string | null
  gatewayMac: string | null
  dnsServers: string[]
  ssid: string | null
  /** Network fingerprint: gateway MAC when known, else `${cidr}|${gatewayIp}`. */
  networkId: string | null
  /** Number of addresses the sweep covers (scope-locked). */
  scopeSize: number
}

export interface AgentStatus {
  monitoring: boolean
  sweeping: boolean
  lastSweepAt: number | null
  lastSweepMs: number | null
  nextSweepAt: number | null
  nmapAvailable: boolean
  nmapVersion: string | null
  lastError: string | null
}

export interface AppInfo {
  version: string
  platform: 'darwin' | 'win32' | 'linux' | string
  username: string
  hostname: string
  dataDir: string
}

export interface NetStats {
  rxMbps: number
  txMbps: number
  rxHistory: number[]
  txHistory: number[]
  /** Online device count per sweep (most recent last). */
  deviceHistory: number[]
  /** New events per hour for the last 12 hours (most recent last). */
  eventHistory: number[]
}

// ---------------------------------------------------------------------------
// Scanning
// ---------------------------------------------------------------------------

export const SCAN_PROFILES = ['quick', 'standard', 'extended'] as const
export type ScanProfile = (typeof SCAN_PROFILES)[number]

export interface TlsInfo {
  subject: string | null
  issuer: string | null
  validFrom: number | null
  validTo: number | null
  selfSigned: boolean
  protocol: string | null
  legacyAccepted: boolean
}

export interface OpenPort {
  port: number
  service: string | null
  product: string | null
  version: string | null
  banner: string | null
  cpe: string[]
  tls: TlsInfo | null
}

export type FindingCategory = 'cve' | 'exposure' | 'misconfig' | 'tls'

export interface Finding {
  /** Unique: `${mac}|${id}|${port ?? '-'}` */
  key: string
  /** Display id: a real CVE id, EXPOSURE-<port>, or VANTA-<CHECK>. */
  id: string
  category: FindingCategory
  title: string
  severity: Severity
  /** CVSS base score for CVEs; VANTA risk score (0–10) otherwise. */
  score: number
  /** Affected host display name. */
  system: string
  /** Short remediation status shown in the table (e.g. Available / Harden / Config). */
  patch: string
  mac: string
  ip: string
  port: number | null
  description: string
  remediation: string
  evidence: string
  references: string[]
  firstSeen: number
  lastSeen: number
}

export interface HostScan {
  mac: string
  ip: string
  scannedAt: number
  openPorts: OpenPort[]
  findingKeys: string[]
  worstSeverity: Severity | null
  /** 0–100 (100 = clean). */
  securityScore: number
}

export interface ScanProgress {
  done: number
  total: number
  current: string | null
}

export interface ScanHistoryPoint {
  ts: number
  counts: Record<Severity, number>
}

export interface ScanResult {
  scanning: boolean
  progress: ScanProgress | null
  profile: ScanProfile | null
  lastScanAt: number | null
  lastDurationMs: number | null
  lastError: string | null
  nmapAvailable: boolean
  findings: Finding[]
  hosts: HostScan[]
  history: ScanHistoryPoint[]
}

export interface ScanRequest {
  profile?: ScanProfile
  macs?: string[]
}

// ---------------------------------------------------------------------------
// Threats
// ---------------------------------------------------------------------------

export const THREAT_RULES = [
  'BASELINE', 'NETWORK_CHANGE', 'NEW_DEVICE', 'DEVICE_OFFLINE', 'IP_CHANGED', 'GATEWAY_CHANGE',
  'GATEWAY_MAC_CHANGE', 'DNS_CHANGE', 'NEW_OPEN_PORT', 'NEW_FINDING', 'HOST_FINDINGS'
] as const
export type ThreatRule = (typeof THREAT_RULES)[number]

export type EventStatus = 'open' | 'acknowledged' | 'resolved'

export interface ThreatEvent {
  id: string
  ts: number
  rule: ThreatRule
  fingerprint: string
  sev: Severity
  source: string
  title: string
  desc: string
  /** Zone column (LAN / Gateway / DNS / device class) — honest substitute for geo region. */
  region: string
  hostMac: string | null
  status: EventStatus
  resolvedAt: number | null
}

export interface ThreatsState {
  events: ThreatEvent[]
  /** Open Critical + High events. */
  activeCount: number
  openCount: number
  acknowledgedCount: number
  lastUpdated: number | null
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

export interface Settings {
  sweepIntervalSec: number
  offlineAfterMissedSweeps: number
  autoScanIntervalMin: number
  scanNewDevices: boolean
  scanProfile: ScanProfile
  useNmap: boolean
  serviceProbes: boolean
  tlsChecks: boolean
  discovery: {
    netbios: boolean
    mdns: boolean
    ssdp: boolean
    reverseDns: boolean
  }
  notifications: {
    enabled: boolean
    minSeverity: Severity
  }
  retentionDays: number
}

export const DEFAULT_SETTINGS: Settings = {
  sweepIntervalSec: 60,
  offlineAfterMissedSweeps: 2,
  autoScanIntervalMin: 0,
  scanNewDevices: true,
  scanProfile: 'standard',
  useNmap: true,
  serviceProbes: true,
  tlsChecks: true,
  discovery: { netbios: true, mdns: true, ssdp: true, reverseDns: true },
  notifications: { enabled: true, minSeverity: 'High' },
  retentionDays: 90
}

export type DeepPartial<T> = { [K in keyof T]?: T[K] extends object ? DeepPartial<T[K]> : T[K] }

export const REPORT_FORMATS = ['html', 'csv', 'json'] as const
export type ReportFormat = (typeof REPORT_FORMATS)[number]

// ---------------------------------------------------------------------------
// Bridge (window.vanta)
// ---------------------------------------------------------------------------

type Unsubscribe = () => void

export interface VantaBridge {
  ping(): Promise<'pong'>
  app: {
    info(): Promise<AppInfo>
    quit(): Promise<void>
  }
  network: {
    current(): Promise<NetworkInfo>
    subscribe(cb: (info: NetworkInfo) => void): Unsubscribe
  }
  status: {
    current(): Promise<AgentStatus>
    subscribe(cb: (status: AgentStatus) => void): Unsubscribe
  }
  devices: {
    list(): Promise<Device[]>
    subscribe(cb: (devices: Device[]) => void): Unsubscribe
    rescan(): Promise<void>
    update(mac: string, patch: DeviceUpdate): Promise<Device | null>
    forget(mac: string): Promise<void>
    history(mac: string): Promise<PresenceSession[]>
  }
  stats: {
    current(): Promise<NetStats>
    subscribe(cb: (stats: NetStats) => void): Unsubscribe
  }
  scan: {
    run(req?: ScanRequest): Promise<void>
    cancel(): Promise<void>
    current(): Promise<ScanResult>
    subscribe(cb: (result: ScanResult) => void): Unsubscribe
  }
  threats: {
    current(): Promise<ThreatsState>
    subscribe(cb: (state: ThreatsState) => void): Unsubscribe
    acknowledge(ids: string[]): Promise<void>
    resolve(ids: string[]): Promise<void>
    acknowledgeAll(): Promise<void>
  }
  settings: {
    get(): Promise<Settings>
    update(patch: DeepPartial<Settings>): Promise<Settings>
    subscribe(cb: (settings: Settings) => void): Unsubscribe
  }
  report: {
    export(format: ReportFormat): Promise<{ saved: boolean; path: string | null }>
  }
  data: {
    clear(): Promise<void>
  }
  /** Main-process requests for the UI (e.g. a notification was clicked). */
  onNavigate(cb: (view: string) => void): Unsubscribe
}
