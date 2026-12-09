import { useVanta } from '../context'

export function HelpView() {
  const { status, app, settings } = useVanta()
  const platform = app?.platform ?? 'linux'
  const nmapCmd = platform === 'darwin' ? 'brew install nmap' : platform === 'win32' ? 'winget install Insecure.Nmap' : 'sudo apt install nmap   # or dnf / pacman'

  return (
    <div className="content fade-in help">
      <div className="settings-grid">
        <div className="card">
          <h3>What VANTA does</h3>
          <p>VANTA watches the network your computer is connected to. It discovers every device on your local subnet, identifies what each one is, checks them for exposed services, weak TLS and known-vulnerable software, and alerts you when something changes — a new device, a router swap, a DNS change, a newly opened port.</p>
          <p>Everything runs on this computer. There is no account, no cloud service and no telemetry. VANTA's network traffic goes to devices on your own subnet, with two exceptions you switch on yourself: downloading CISA's Known Exploited Vulnerabilities catalog, and sending alerts to a webhook or ntfy URL you configure.</p>
        </div>

        <div className="card">
          <h3>How discovery works</h3>
          <ul>
            <li>Every sweep sends a NetBIOS name query to each address in your subnet (capped at 1024 addresses) so the OS learns their hardware addresses, then reads the system neighbour (ARP) table.</li>
            <li>Liveness is confirmed with lightweight TCP connection attempts (falling back to ping) — no raw packets, no admin rights.</li>
            <li>Names and types come from mDNS/Bonjour, SSDP/UPnP descriptions, NetBIOS, reverse DNS via your router, and the IEEE OUI vendor registry.</li>
            <li>A device is only marked offline after it misses {settings.offlineAfterMissedSweeps} sweep{settings.offlineAfterMissedSweeps === 1 ? '' : 's'} in a row, so sleeping phones don't flap.</li>
          </ul>
        </div>

        <div className="card">
          <h3>Internet exposure</h3>
          <ul>
            <li>VANTA asks your router, read-only, which ports it forwards from the internet (UPnP <span className="mono">GetGenericPortMappingEntry</span>) and what its external address is (UPnP or NAT-PMP). It never adds, removes or changes a mapping.</li>
            <li>A new mapping raises an alert: games and apps open ports this way, but so does malware. Mappings to remote desktop, SMB, telnet, databases or VNC are flagged as risky.</li>
            <li>The NAT type tells you whether mappings are actually reachable: with carrier-grade NAT (100.64.0.0/10) or double NAT, usually not.</li>
            <li>If the router reports nothing, UPnP is off or locked down — the safer setting. Check its port-forwarding page for manual rules.</li>
          </ul>
        </div>

        <div className="card">
          <h3>Tripwires, ARP and DHCP integrity</h3>
          <ul>
            <li>Tripwires are decoy ports on this computer ({settings.canary.ports.join(', ')}). Nothing legitimate connects to them, so a connection means a device is probing your network; three ports within a minute is reported as a port scan. Connections are closed immediately and nothing is ever sent back.</li>
            <li>The first time tripwires start, macOS or Windows may ask whether VANTA may accept incoming connections: allow it on private networks.</li>
            <li>VANTA alerts when one device answers for another device's IP address (ARP spoofing) and when this computer's DHCP lease suddenly comes from a different server (rogue DHCP).</li>
          </ul>
        </div>

        <div className="card">
          <h3>Actively exploited vulnerabilities</h3>
          <ul>
            <li>Download CISA's Known Exploited Vulnerabilities catalog from Settings or the Exposure page. CVE findings that appear in it get a KEV badge and sort first.</li>
            <li>Your router's manufacturer and model (from its UPnP description) are matched against the catalog; matches appear as router advisories. Matching requires a model number in the CVE's product field, so a vendor-only match does not trigger it.</li>
          </ul>
        </div>

        <div className="card">
          <h3>Alerts outside the app</h3>
          <ul>
            <li>Turn on <b>Run in background</b> to keep monitoring with the window closed (tray / menu bar icon).</li>
            <li>A webhook receives JSON for each batch of new alerts; with a secret, an <span className="mono">X-Vanta-Signature: sha256=…</span> HMAC header lets the receiver verify it. ntfy delivers push notifications to your phone.</li>
          </ul>
        </div>

        <div className="card">
          <h3>How scanning works</h3>
          <ul>
            <li>TCP connect scan of the selected profile's ports, followed by read-only service probes (the same greetings nmap sends).</li>
            <li>Findings cover risky exposures (Telnet, ADB, VNC…), unauthenticated services (Redis, Docker API, MQTT, Elasticsearch, anonymous FTP), TLS hygiene and a curated set of high-impact CVEs.</li>
            <li><b>Caveat:</b> CVEs are matched from advertised versions. Linux distributions often backport fixes without changing the version string, so always confirm against your vendor's advisory.</li>
            <li>Deep scan: when <code>nmap</code> is installed VANTA runs an unprivileged <code>-sV</code> on already-open ports for better product/version detection. {status.nmapAvailable ? <>Detected: <code>nmap {status.nmapVersion}</code>.</> : <>Not detected — install with <code>{nmapCmd}</code> and restart VANTA.</>}</li>
          </ul>
        </div>

        <div className="card">
          <h3>Alerts</h3>
          <ul>
            <li><b>Acknowledge</b> means “expected”: acknowledging a <i>New device</i> alert marks the device trusted; acknowledging a <i>Gateway hardware address changed</i> alert accepts the new router.</li>
            <li>The same alert is never raised twice while it's open or acknowledged. Resolved alerts can recur after a 30-minute cool-down.</li>
            <li>Moving your laptop to another network does not raise alerts: each network keeps its own baseline.</li>
          </ul>
          <h3 style={{ marginTop: 14 }}>Severity</h3>
          <p><span className="sev crit">Critical</span> remote takeover likely · <span className="sev high">High</span> serious exposure · <span className="sev med">Medium</span> hardening needed · <span className="sev low">Low</span> informational / hygiene.</p>
        </div>

        <div className="card">
          <h3>Keyboard</h3>
          <ul>
            <li><code>{platform === 'darwin' ? '⌘' : 'Ctrl'} K</code> — search devices, findings and alerts</li>
            <li><code>Esc</code> — close a detail panel or the search</li>
          </ul>
        </div>

        <div className="card">
          <h3>Troubleshooting</h3>
          <ul>
            <li><b>No devices found:</b> make sure you're connected to Wi-Fi/Ethernet (not only a VPN). Some guest networks isolate clients — nothing can be discovered there.</li>
            <li><b>Few names:</b> enable mDNS and SSDP in Settings; many devices only announce themselves that way.</li>
            <li><b>Logs:</b> <code>{app ? `${app.dataDir}/logs/vanta.log` : 'logs/vanta.log in the data folder'}</code></li>
          </ul>
        </div>
      </div>
    </div>
  )
}
