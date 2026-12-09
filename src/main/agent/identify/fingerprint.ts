import type { DeviceClass } from '@shared/types'

// Evidence-scored device classification. Every signal adds weighted votes; the class with the
// highest total wins and the margin over the runner-up becomes the confidence. Rules are data.

export interface FingerprintInput {
  isGateway: boolean
  isSelf: boolean
  vendor: string | null
  privateMac: boolean
  hostname: string | null
  netbiosName: string | null
  mdnsServices: string[]
  models: string[]
  ssdp: { server: string | null; deviceType: string | null; manufacturer: string | null; types: string[] } | null
  openPorts: number[]
}

export interface Fingerprint {
  deviceClass: DeviceClass
  confidence: number
  evidence: string[]
  os: string | null
}

type Rule = [RegExp, DeviceClass, number]

const VENDOR_RULES: Rule[] = [
  [/hikvision|dahua|axis comm|reolink|amcrest|hanwha|uniview|lorex|foscam|wyze|arlo|eufy|annke|vivotek|mobotix|ezviz/i, 'camera', 3],
  [/synology|qnap|western digital|buffalo|asustor|drobo|terramaster/i, 'nas', 3],
  [/sony interactive|nintendo|valve/i, 'console', 3],
  [/roku|vizio|\btcl\b|hisense|lg electronics|sharp|funai|tivo|skyworth|vestel/i, 'tv', 2],
  [/sonos|bose|harman|denon|marantz|yamaha|bang & olufsen|amazon technologies/i, 'speaker', 2],
  [/canon|epson|seiko epson|brother|xerox|lexmark|kyocera|ricoh|konica|zebra/i, 'printer', 2],
  [/^hp\b|hewlett/i, 'printer', 1],
  [/ubiquiti|netgear|tp-link|asustek|cisco|linksys|eero|aruba|mikrotik|routerboard|juniper|fortinet|sonicwall|zyxel|d-link|\bavm\b|arris|sagemcom|technicolor|draytek|cradlepoint|ruckus|meraki|peplink|gl technologies|tenda|actiontec|calix|commscope/i, 'router', 2],
  [/espressif|tuya|shelly|allterco|silicon lab|particle|sonoff|itead|lifx|signify|philips lighting|ecobee|nest labs|tado|netatmo|chamberlain|belkin|meross|wiz connected|leviton|lutron|broadlink|govee|yeelight|ring llc|august home/i, 'iot', 3],
  [/murata|azurewave|texas instruments|nordic semi|realtek/i, 'iot', 1],
  [/raspberry|supermicro|vmware|proxmox|qemu|xensource|parallels/i, 'server', 3],
  [/intel corporate|dell|lenovo|micro-star|gigabyte|asrock|liteon|hon hai|foxconn|framework comp/i, 'computer', 1],
  [/oneplus|oppo|vivo mobile|motorola mobility|huawei device|xiaomi communications|honor device|samsung electronics|google/i, 'phone', 1],
  [/^apple/i, 'phone', 1]
]

const HOSTNAME_RULES: Rule[] = [
  [/iphone|android|galaxy|pixel|oneplus|redmi|^moto|^sm-[a-z]\d/i, 'phone', 3],
  [/ipad|kindle|\btab\b|galaxy-?tab|fire-?hd/i, 'tablet', 4],
  [/macbook|imac|mac-?mini|mac-?pro|mac-?studio|^desktop-|^laptop-|^win-|thinkpad|surface|-pc$|^pc-|workstation/i, 'computer', 3],
  [/\btv\b|-tv|tv-|roku|chromecast|appletv|apple-tv|bravia|firetv|fire-tv|shield|webos|tizen/i, 'tv', 3],
  [/echo|sonos|homepod|nest-?mini|nest-?audio|google-?home|alexa/i, 'speaker', 3],
  [/printer|epson|brother|canon|laserjet|officejet|deskjet|envy|^hp[0-9a-f]{6}|^npi[0-9a-f]{6}/i, 'printer', 3],
  [/cam\b|camera|^ipc|\bnvr\b|\bdvr\b|doorbell|^cam-|-cam/i, 'camera', 3],
  [/\bnas\b|^nas|diskstation|synology|qnap|truenas|unraid|readynas|mycloud/i, 'nas', 3],
  [/ps4|ps5|playstation|xbox|nintendo/i, 'console', 3],
  [/router|gateway|^ap-|unifi|eero|orbi|deco|fritz|^rt-|openwrt|pfsense|opnsense/i, 'router', 3],
  [/watch/i, 'watch', 2],
  [/server|^srv|proxmox|esxi|\bpve\b|homeassistant|home-assistant|raspberrypi|pihole|^pi$|ubuntu|debian|fedora/i, 'server', 2],
  [/^esp[-_]|esp32|esp8266|shelly|tasmota|tuya|hue-?bridge|philips-hue|nest|ecobee|plug|bulb|light|sensor|thermostat|wled/i, 'iot', 3]
]

const SERVICE_RULES: Rule[] = [
  [/_ipps?\._tcp|_printer\._tcp|_pdl-datastream|_uscan|_scanner/i, 'printer', 4],
  [/_googlecast|_androidtvremote2|_amzn-wplay|_nvstream/i, 'tv', 4],
  [/_airplay/i, 'tv', 2],
  [/_raop/i, 'speaker', 2],
  [/_spotify-connect|_sonos/i, 'speaker', 4],
  [/_hap\._tcp|_homekit|_matterc?\._tcp|_hue|_esphomelib|_mqtt|_elg/i, 'iot', 4],
  [/_apple-mobdev2/i, 'phone', 3],
  [/_companion-link/i, 'phone', 2],
  [/_workstation/i, 'computer', 2],
  [/_adisk|_nfs/i, 'nas', 2],
  [/_smb|_afpovertcp/i, 'computer', 1],
  [/_ssh|_sftp-ssh/i, 'server', 2],
  [/_plexmediasvr|_home-assistant|_octoprint/i, 'server', 3],
  [/_xbox/i, 'console', 4]
]

const MODEL_RULES: Array<[RegExp, DeviceClass, string | null]> = [
  [/^(macbook|macmini|macpro|imac|mac\d+,\d+|mac-?studio)/i, 'computer', 'macOS'],
  [/^iphone/i, 'phone', 'iOS'],
  [/^ipad/i, 'tablet', 'iPadOS'],
  [/^appletv/i, 'tv', 'tvOS'],
  [/^(audioaccessory|homepod)/i, 'speaker', null],
  [/^watch\d/i, 'watch', 'watchOS'],
  [/chromecast|google tv|bravia|android tv|fire tv|roku|shield/i, 'tv', null],
  [/google home|nest (mini|audio)|echo|sonos/i, 'speaker', null],
  [/nest hub|nest cam|ring/i, 'iot', null],
  [/laserjet|officejet|deskjet|envy|ecotank|workforce|brother|pixma|imageclass|xerox|lexmark/i, 'printer', null],
  [/diskstation|ds\d{3,4}|ts-\d{3}/i, 'nas', null]
]

const SSDP_RULES: Rule[] = [
  [/InternetGatewayDevice|WANDevice|WANConnectionDevice/i, 'router', 4],
  [/:Printer:/i, 'printer', 4],
  [/DigitalSecurityCamera|:camera/i, 'camera', 4],
  [/dial-multiscreen|roku:ecp/i, 'tv', 4],
  [/:MediaServer:/i, 'nas', 2],
  [/:MediaRenderer:/i, 'tv', 2],
  [/ZonePlayer/i, 'speaker', 4]
]

const SSDP_SERVER_RULES: Rule[] = [
  [/roku|tizen|webos|bravia|android ?tv|vizio|aquos|smarttv/i, 'tv', 3],
  [/sonos/i, 'speaker', 4],
  [/synology|qnap/i, 'nas', 4],
  [/hikvision|dahua|ipcam/i, 'camera', 4],
  [/miniupnpd/i, 'router', 2],
  [/xbox|playstation/i, 'console', 4],
  [/windows/i, 'computer', 1]
]

const PORT_RULES: Array<[number[], DeviceClass, number, boolean]> = [
  // [ports, class, weight, requireAll]
  [[9100], 'printer', 3, false],
  [[631], 'printer', 2, false],
  [[515], 'printer', 2, false],
  [[554], 'camera', 2, false],
  [[8554], 'camera', 2, false],
  [[62078], 'phone', 3, false],
  [[5000, 5001], 'nas', 3, true],
  [[2049], 'nas', 2, false],
  [[3389], 'computer', 3, false],
  [[445], 'computer', 1, false],
  [[8008, 8009], 'tv', 3, false],
  [[1883], 'iot', 1, false],
  [[32400], 'server', 2, false],
  [[53], 'router', 2, false],
  [[3306], 'server', 2, false],
  [[5432], 'server', 2, false],
  [[5900], 'computer', 1, false]
]

function osHint(input: FingerprintInput): string | null {
  for (const m of input.models) {
    for (const [re, , os] of MODEL_RULES) if (os && re.test(m)) return os
  }
  const server = input.ssdp?.server ?? ''
  if (/windows/i.test(server)) return 'Windows'
  if (/linux/i.test(server)) return 'Linux'
  return null
}

export function fingerprint(input: FingerprintInput): Fingerprint {
  const os = osHint(input)
  if (input.isSelf) return { deviceClass: 'computer', confidence: 1, evidence: ['this device (VANTA host)'], os }
  if (input.isGateway) return { deviceClass: 'router', confidence: 1, evidence: ['default gateway of this network'], os }

  const votes = new Map<DeviceClass, number>()
  const evidence: Array<[number, string]> = []
  const vote = (cls: DeviceClass, w: number, why: string) => {
    votes.set(cls, (votes.get(cls) ?? 0) + w)
    evidence.push([w, `${why} → ${cls}`])
  }
  const applyAll = (rules: Rule[], value: string | null | undefined, label: string) => {
    if (!value) return
    const seen = new Set<DeviceClass>()
    for (const [re, cls, w] of rules) {
      if (!seen.has(cls) && re.test(value)) {
        seen.add(cls)
        vote(cls, w, `${label} "${value}"`)
      }
    }
  }

  for (const m of input.models) {
    for (const [re, cls] of MODEL_RULES) {
      if (re.test(m)) {
        vote(cls, 6, `model "${m}"`)
        break
      }
    }
  }
  for (const svc of input.mdnsServices) applyAll(SERVICE_RULES, svc, 'mDNS service')
  if (input.ssdp) {
    for (const t of [input.ssdp.deviceType, ...input.ssdp.types]) applyAll(SSDP_RULES, t, 'UPnP type')
    applyAll(SSDP_SERVER_RULES, input.ssdp.server, 'UPnP server')
    applyAll(VENDOR_RULES, input.ssdp.manufacturer, 'UPnP manufacturer')
  }
  applyAll(HOSTNAME_RULES, input.hostname, 'hostname')
  if (input.netbiosName) {
    applyAll(HOSTNAME_RULES, input.netbiosName, 'NetBIOS name')
    vote('computer', 1, `NetBIOS name "${input.netbiosName}"`)
  }
  applyAll(VENDOR_RULES, input.vendor, 'vendor')
  const ports = new Set(input.openPorts)
  for (const [ps, cls, w, all] of PORT_RULES) {
    const hit = all ? ps.every((p) => ports.has(p)) : ps.some((p) => ports.has(p))
    if (hit) vote(cls, w, `open port ${ps.join('+')}`)
  }
  if (input.privateMac && !votes.size) {
    // randomized MACs are almost always phones/tablets/laptops joining Wi-Fi
    vote('phone', 1, 'private (randomized) MAC')
  }

  const ranked = [...votes.entries()].sort((a, b) => b[1] - a[1])
  if (ranked.length === 0) return { deviceClass: 'unknown', confidence: 0, evidence: [], os }
  const [top, second] = [ranked[0]!, ranked[1]]
  const confidence = Math.max(0, Math.min(1, top[1] / (top[1] + (second?.[1] ?? 0) + 2)))
  const ev = evidence
    .sort((a, b) => b[0] - a[0])
    .map(([, e]) => e)
    .filter((e, i, arr) => arr.indexOf(e) === i)
    .slice(0, 8)
  return { deviceClass: top[0], confidence: Math.round(confidence * 100) / 100, evidence: ev, os }
}
