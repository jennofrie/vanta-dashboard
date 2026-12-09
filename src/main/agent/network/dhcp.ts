// Which DHCP server gave this computer its lease. A different server on a known network is the
// unprivileged half of rogue-DHCP detection (an attacker answering DHCP to become the gateway).
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { isIPv4 } from '../util/ip'

const run = promisify(execFile)

/** macOS `ipconfig getoption <if> server_identifier` prints the address alone. Pure. */
export function parseMacDhcp(stdout: string): string | null {
  const v = stdout.trim()
  return isIPv4(v) ? v : null
}

/** Linux `nmcli -t -f DHCP4 device show <if>`: `DHCP4.OPTION[n]:dhcp_server_identifier = a.b.c.d`. Pure. */
export function parseNmcliDhcp(stdout: string): string | null {
  for (const line of stdout.split('\n')) {
    const m = line.match(/dhcp_server_identifier\s*=\s*(\S+)/)
    if (m && isIPv4(m[1]!)) return m[1]!
  }
  return null
}

/** Windows: Win32_NetworkAdapterConfiguration as JSON; pick the adapter holding `ip`. Pure. */
export function parseWindowsDhcp(stdout: string, ip: string): string | null {
  try {
    const raw: unknown = JSON.parse(stdout)
    const list = Array.isArray(raw) ? raw : [raw]
    for (const a of list) {
      if (typeof a !== 'object' || a === null) continue
      const { DHCPServer, IPAddress } = a as { DHCPServer?: unknown; IPAddress?: unknown }
      const ips = Array.isArray(IPAddress) ? IPAddress : [IPAddress]
      if (ips.includes(ip) && typeof DHCPServer === 'string' && isIPv4(DHCPServer)) return DHCPServer
    }
  } catch {
    // not JSON
  }
  return null
}

const SAFE_IFACE = /^[\w.:-]{1,32}$/

/** Best effort; null for static addresses, unknown platforms or any error. */
export async function getDhcpServer(iface: string, ip: string, platform: NodeJS.Platform = process.platform): Promise<string | null> {
  try {
    if (platform === 'darwin' && SAFE_IFACE.test(iface)) {
      const { stdout } = await run('ipconfig', ['getoption', iface, 'server_identifier'], { timeout: 3000 })
      return parseMacDhcp(stdout)
    }
    if (platform === 'linux' && SAFE_IFACE.test(iface)) {
      const { stdout } = await run('nmcli', ['-t', '-f', 'DHCP4', 'device', 'show', iface], { timeout: 3000 })
      return parseNmcliDhcp(stdout)
    }
    if (platform === 'win32') {
      const ps = 'Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=true" | Select-Object DHCPServer,IPAddress | ConvertTo-Json -Compress'
      const { stdout } = await run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps], { timeout: 6000, windowsHide: true })
      return parseWindowsDhcp(stdout, ip)
    }
  } catch {
    // command missing (no NetworkManager), static address, or timeout
  }
  return null
}
