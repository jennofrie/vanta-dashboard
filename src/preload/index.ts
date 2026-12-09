import { contextBridge, ipcRenderer, type IpcRendererEvent } from 'electron'
import type { VantaBridge } from '@shared/types'

const invoke = <T>(channel: string, ...args: unknown[]) => ipcRenderer.invoke(`vanta:${channel}`, ...args) as Promise<T>

function on<T>(channel: string, cb: (payload: T) => void): () => void {
  const listener = (_e: IpcRendererEvent, payload: T) => cb(payload)
  ipcRenderer.on(`vanta:${channel}`, listener)
  return () => {
    ipcRenderer.removeListener(`vanta:${channel}`, listener)
  }
}

const api: VantaBridge = {
  ping: () => invoke('ping'),
  app: {
    info: () => invoke('app:info'),
    quit: () => invoke('app:quit')
  },
  network: {
    current: () => invoke('network:current'),
    subscribe: (cb) => on('network', cb)
  },
  status: {
    current: () => invoke('status:current'),
    subscribe: (cb) => on('status', cb)
  },
  devices: {
    list: () => invoke('devices:list'),
    subscribe: (cb) => on('devices', cb),
    rescan: () => invoke('devices:rescan'),
    update: (mac, patch) => invoke('devices:update', mac, patch),
    forget: (mac) => invoke('devices:forget', mac),
    history: (mac) => invoke('devices:history', mac)
  },
  stats: {
    current: () => invoke('stats:current'),
    subscribe: (cb) => on('stats', cb)
  },
  scan: {
    run: (req) => invoke('scan:run', req ?? {}),
    cancel: () => invoke('scan:cancel'),
    current: () => invoke('scan:current'),
    subscribe: (cb) => on('scan', cb)
  },
  threats: {
    current: () => invoke('threats:current'),
    subscribe: (cb) => on('threats', cb),
    acknowledge: (ids) => invoke('threats:acknowledge', ids),
    resolve: (ids) => invoke('threats:resolve', ids),
    acknowledgeAll: () => invoke('threats:acknowledgeAll')
  },
  settings: {
    get: () => invoke('settings:get'),
    update: (patch) => invoke('settings:update', patch),
    subscribe: (cb) => on('settings', cb)
  },
  report: {
    export: (format) => invoke('report:export', format)
  },
  data: {
    clear: () => invoke('data:clear')
  },
  edge: {
    current: () => invoke('edge:current'),
    subscribe: (cb) => on('edge', cb),
    audit: () => invoke('edge:audit')
  },
  canary: {
    current: () => invoke('canary:current'),
    subscribe: (cb) => on('canary', cb)
  },
  intel: {
    current: () => invoke('intel:current'),
    subscribe: (cb) => on('intel', cb),
    updateKev: () => invoke('intel:updateKev')
  },
  integrations: {
    test: () => invoke('integrations:test')
  },
  onNavigate: (cb) => on('navigate', cb)
}

contextBridge.exposeInMainWorld('vanta', api)
