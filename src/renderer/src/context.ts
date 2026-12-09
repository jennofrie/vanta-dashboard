/** Shared renderer state: types, empty defaults and hooks. The provider lives in state.tsx. */
import { createContext, useContext } from 'react'
import type {
  AgentStatus, AppInfo, CanaryState, Device, EdgeState, IntelState, NetStats, NetworkInfo, ScanResult, Settings, ThreatsState, VantaBridge
} from '@shared/types'

export const EMPTY_STATS: NetStats = { rxMbps: 0, txMbps: 0, rxHistory: [], txHistory: [], deviceHistory: [], eventHistory: [] }
export const EMPTY_SCAN: ScanResult = {
  scanning: false, progress: null, profile: null, lastScanAt: null, lastDurationMs: null, lastError: null,
  nmapAvailable: false, findings: [], hosts: [], history: []
}
export const EMPTY_THREATS: ThreatsState = { events: [], activeCount: 0, openCount: 0, acknowledgedCount: 0, lastUpdated: null }
export const EMPTY_NETWORK: NetworkInfo = {
  iface: null, ip: null, mac: null, netmask: null, cidr: null, gatewayIp: null, gatewayMac: null, dnsServers: [], dhcpServer: null, ssid: null, networkId: null, scopeSize: 0
}
export const EMPTY_EDGE: EdgeState = {
  checkedAt: null, checking: false, gatewayIp: null, upnp: 'not-checked', natPmp: false, router: null, externalIp: null,
  externalIpSource: null, nat: 'unknown', mappings: [], advisories: [], error: null
}
export const EMPTY_CANARY: CanaryState = { enabled: false, boundIp: null, listening: [], failed: [], hits: [] }
export const EMPTY_INTEL: IntelState = { kevCount: 0, kevUpdatedAt: null, kevCatalogVersion: null, updating: false, error: null }
export const EMPTY_STATUS: AgentStatus = {
  monitoring: false, sweeping: false, lastSweepAt: null, lastSweepMs: null, nextSweepAt: null, nmapAvailable: false, nmapVersion: null, lastError: null
}

export interface VantaState {
  ready: boolean
  devices: Device[]
  stats: NetStats
  scan: ScanResult
  threats: ThreatsState
  settings: Settings
  network: NetworkInfo
  status: AgentStatus
  edge: EdgeState
  canary: CanaryState
  intel: IntelState
  app: AppInfo | null
  /** Ticks every 15 s so relative times ("2 min ago") stay fresh. */
  now: number
  api: VantaBridge | null
}

export const VantaContext = createContext<VantaState | null>(null)

export function useVanta(): VantaState {
  const v = useContext(VantaContext)
  if (!v) throw new Error('useVanta must be used inside <VantaProvider>')
  return v
}

/** Fire-and-forget bridge call that never produces an unhandled rejection. */
export function call<T>(p: Promise<T> | undefined | null): void {
  void p?.catch((e) => console.error('[vanta]', e))
}
