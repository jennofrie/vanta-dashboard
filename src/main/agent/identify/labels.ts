import type { DeviceClass } from '@shared/types'

// DeviceClass → Icon name (src/renderer/src/components/Icon.tsx), table label, and role.
const ICON: Record<DeviceClass, string> = {
  router: 'router', server: 'server', computer: 'device', phone: 'phone', tablet: 'tablet',
  tv: 'tv', camera: 'camera', speaker: 'speaker', watch: 'watch', printer: 'printer',
  nas: 'disk', console: 'gamepad', iot: 'cpu', unknown: 'globe'
}
const TYPE_LABEL: Record<DeviceClass, string> = {
  router: 'Router', server: 'Server', computer: 'Computer', phone: 'Phone', tablet: 'Tablet',
  tv: 'Display', camera: 'Camera', speaker: 'Speaker', watch: 'Wearable', printer: 'Printer',
  nas: 'Storage', console: 'Console', iot: 'IoT', unknown: 'Unknown'
}
const ROLE: Record<DeviceClass, string> = {
  router: 'Gateway', server: 'Server', computer: 'Endpoint', phone: 'Endpoint', tablet: 'Endpoint',
  tv: 'Endpoint', camera: 'Sensor', speaker: 'IoT', watch: 'IoT', printer: 'Peripheral',
  nas: 'Server', console: 'Endpoint', iot: 'IoT', unknown: 'Endpoint'
}

export function labelsFor(cls: DeviceClass, isGateway = false): { ico: string; type: string; role: string } {
  return { ico: ICON[cls], type: TYPE_LABEL[cls], role: isGateway ? 'Gateway' : ROLE[cls] }
}

/** Classes that normally stay on the network; only these raise "went offline" alerts. */
export const STATIONARY_CLASSES: ReadonlySet<DeviceClass> = new Set<DeviceClass>([
  'router', 'server', 'printer', 'nas', 'camera', 'tv', 'speaker', 'iot'
])

/** Zone shown in the threat feed's "Region" column (honest substitute for geo region). */
export function zoneFor(cls: DeviceClass, isGateway: boolean): string {
  if (isGateway) return 'Gateway'
  if (cls === 'iot' || cls === 'camera' || cls === 'speaker') return 'IoT'
  if (cls === 'server' || cls === 'nas') return 'Servers'
  return 'LAN'
}
