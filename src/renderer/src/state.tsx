import { useEffect, useMemo, useState, type ReactNode } from 'react'
import type { AgentStatus, AppInfo, CanaryState, Device, EdgeState, IntelState, NetStats, NetworkInfo, ScanResult, Settings, ThreatsState, VantaBridge } from '@shared/types'
import { DEFAULT_SETTINGS } from '@shared/types'
import { VantaContext, EMPTY_CANARY, EMPTY_EDGE, EMPTY_INTEL, EMPTY_NETWORK, EMPTY_SCAN, EMPTY_STATS, EMPTY_STATUS, EMPTY_THREATS, type VantaState } from './context'

function bridge(): VantaBridge | null {
  return typeof window !== 'undefined' && (window as { vanta?: VantaBridge }).vanta ? window.vanta : null
}

/** Single subscription point: one IPC listener per channel for the whole UI. */
export function VantaProvider({ children }: { children: ReactNode }) {
  const api = bridge()
  const [ready, setReady] = useState(false)
  const [devices, setDevices] = useState<Device[]>([])
  const [stats, setStats] = useState<NetStats>(EMPTY_STATS)
  const [scan, setScan] = useState<ScanResult>(EMPTY_SCAN)
  const [threats, setThreats] = useState<ThreatsState>(EMPTY_THREATS)
  const [settings, setSettings] = useState<Settings>(DEFAULT_SETTINGS)
  const [network, setNetwork] = useState<NetworkInfo>(EMPTY_NETWORK)
  const [status, setStatus] = useState<AgentStatus>(EMPTY_STATUS)
  const [edge, setEdge] = useState<EdgeState>(EMPTY_EDGE)
  const [canary, setCanary] = useState<CanaryState>(EMPTY_CANARY)
  const [intel, setIntel] = useState<IntelState>(EMPTY_INTEL)
  const [app, setApp] = useState<AppInfo | null>(null)
  const [now, setNow] = useState(() => Date.now())

  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 15_000)
    return () => clearInterval(t)
  }, [])

  useEffect(() => {
    if (!api) return
    let live = true
    const guard = <T,>(set: (v: T) => void) => (v: T) => {
      if (live && v !== undefined && v !== null) set(v)
    }
    const unsubs = [
      api.devices.subscribe(guard(setDevices)),
      api.stats.subscribe(guard(setStats)),
      api.scan.subscribe(guard(setScan)),
      api.threats.subscribe(guard(setThreats)),
      api.settings.subscribe(guard(setSettings)),
      api.network.subscribe(guard(setNetwork)),
      api.status.subscribe(guard(setStatus)),
      api.edge.subscribe(guard(setEdge)),
      api.canary.subscribe(guard(setCanary)),
      api.intel.subscribe(guard(setIntel))
    ]
    const swallow = () => undefined
    void Promise.allSettled([
      api.devices.list().then(guard(setDevices), swallow),
      api.stats.current().then(guard(setStats), swallow),
      api.scan.current().then(guard(setScan), swallow),
      api.threats.current().then(guard(setThreats), swallow),
      api.settings.get().then(guard(setSettings), swallow),
      api.network.current().then(guard(setNetwork), swallow),
      api.status.current().then(guard(setStatus), swallow),
      api.edge.current().then(guard(setEdge), swallow),
      api.canary.current().then(guard(setCanary), swallow),
      api.intel.current().then(guard(setIntel), swallow),
      api.app.info().then(guard(setApp), swallow)
    ]).then(() => {
      if (live) setReady(true)
    })
    return () => {
      live = false
      for (const u of unsubs) u()
    }
  }, [api])

  const value = useMemo<VantaState>(
    () => ({ ready, devices, stats, scan, threats, settings, network, status, edge, canary, intel, app, now, api }),
    [ready, devices, stats, scan, threats, settings, network, status, edge, canary, intel, app, now, api]
  )
  return <VantaContext.Provider value={value}>{children}</VantaContext.Provider>
}
