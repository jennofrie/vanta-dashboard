import { createContext, useContext } from 'react'
import type { ThreatEvent } from '@shared/types'

export type ViewId = 'dashboard' | 'threats' | 'alerts' | 'devices' | 'network' | 'exposure' | 'vulnerabilities' | 'help' | 'settings'
export const VIEW_IDS: readonly ViewId[] = ['dashboard', 'threats', 'alerts', 'devices', 'network', 'exposure', 'vulnerabilities', 'help', 'settings']

export type DrawerTarget = { kind: 'device'; mac: string } | { kind: 'finding'; key: string } | null

export interface Nav {
  view: ViewId
  go(view: ViewId): void
  openDevice(mac: string): void
  openFinding(key: string): void
  closeDrawer(): void
}

const noop = () => {}
export const NavContext = createContext<Nav>({ view: 'dashboard', go: noop, openDevice: noop, openFinding: noop, closeDrawer: noop })
export const useNav = () => useContext(NavContext)

/** Jump from a threat event to the most specific place that explains it. */
export function investigate(e: ThreatEvent, nav: Nav): void {
  if (e.rule === 'NEW_FINDING') nav.openFinding(e.fingerprint.slice('NEW_FINDING|'.length))
  else if (e.rule === 'UPNP_MAPPING' || e.rule === 'ROUTER_ADVISORY' || e.rule === 'WAN_IP_CHANGE') nav.go('exposure')
  else if (e.hostMac) nav.openDevice(e.hostMac)
  else if (e.rule === 'CANARY_TOUCH' || e.rule === 'CANARY_SCAN') nav.go('exposure')
  else if (e.rule === 'HOST_FINDINGS') nav.go('vulnerabilities')
  else nav.go('network')
}
