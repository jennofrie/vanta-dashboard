import { Icon } from '../components/Icon'
import { useVanta, call } from '../context'
import { useNav } from '../nav'
import { relTime } from '../format'
import type { NatKind } from '@shared/types'

const NAT_LABEL: Record<NatKind, { text: string; tone: string; hint: string }> = {
  public: { text: 'Public address', tone: 'ok', hint: 'Your router holds a public internet address. Port mappings below are reachable from the whole internet.' },
  cgnat: { text: 'Carrier-grade NAT', tone: 'ok', hint: 'Your ISP shares one public address between customers (100.64.0.0/10). Port mappings are usually NOT reachable from the internet.' },
  'double-nat': { text: 'Double NAT', tone: 'warn', hint: 'Your router sits behind another router (its "external" address is private). Mappings only reach the upstream network.' },
  unknown: { text: 'Unknown', tone: '', hint: 'The router did not report its external address (UPnP and NAT-PMP are off or locked down).' }
}

export function ExposureView() {
  const { edge, canary, intel, settings, network, now, api } = useVanta()
  const nav = useNav()
  const nat = NAT_LABEL[edge.nat]
  const risky = edge.mappings.filter((m) => m.risky)
  const audited = edge.checkedAt !== null
  const routerName = [edge.router?.manufacturer, edge.router?.modelName ?? edge.router?.friendlyName].filter(Boolean).join(' ')

  return (
    <div className="content fade-in">
      <div className="vuln-grid">
        <div className="stat">
          <div className="num mono" style={{ fontSize: edge.externalIp ? 22 : undefined }}>{edge.externalIp ?? '—'}</div>
          <div className="lbl">External address</div>
          <div className="trend">{edge.externalIpSource ? `reported via ${edge.externalIpSource === 'upnp' ? 'UPnP' : 'NAT-PMP'}` : 'not reported by the router'}</div>
        </div>
        <div className="stat">
          <div className="num" style={{ fontSize: 20, color: nat.tone === 'warn' ? 'var(--amber)' : undefined }}>{nat.text}</div>
          <div className="lbl">NAT</div>
          <div className="trend">{edge.nat === 'cgnat' ? 'inbound ports rarely reachable' : edge.nat === 'public' ? 'inbound ports reachable' : '—'}</div>
        </div>
        <div className="stat" style={risky.length ? { borderColor: 'oklch(0.50 0.22 28)' } : undefined}>
          <div className="num" style={risky.length ? { color: 'var(--red)' } : undefined}>{edge.mappings.length}</div>
          <div className="lbl">Port mappings</div>
          <div className="trend">{risky.length ? `${risky.length} expose risky services` : edge.upnp === 'available' ? 'none risky' : 'UPnP control unavailable'}</div>
        </div>
        <div className="stat">
          <div className="num" style={{ color: canary.listening.length ? 'var(--lime)' : undefined }}>{canary.listening.length}</div>
          <div className="lbl">Tripwires armed</div>
          <div className="trend">{canary.hits.length ? `${canary.hits.length} touch${canary.hits.length === 1 ? '' : 'es'} recorded` : settings.canary.enabled ? 'no LAN probes seen' : 'off — enable in Settings'}</div>
        </div>
      </div>

      <div className="card">
        <div className="card-head">
          <div>
            <div className="card-title">Router edge</div>
            <div className="card-sub">
              Read-only UPnP and NAT-PMP queries to {edge.gatewayIp ?? network.gatewayIp ?? 'your router'} · last audit {relTime(edge.checkedAt, now)}
              {routerName ? ` · ${routerName}` : ''}
            </div>
          </div>
          <button className="btn primary" disabled={edge.checking || !network.gatewayIp || !settings.edge.enabled} onClick={() => call(api?.edge.audit())}>
            <Icon name="refresh" size={12}/>{edge.checking ? 'Auditing…' : 'Audit now'}
          </button>
        </div>
        {!settings.edge.enabled && <div className="banner" style={{ marginBottom: 14 }}><Icon name="globe" size={14}/>Router audits are turned off in Settings.</div>}
        <div className="kv-list" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', marginBottom: 14 }}>
          <div className="kv"><span className="k">UPnP control</span><span className={`v ${!audited ? '' : edge.upnp === 'available' ? 'warn' : 'ok'}`}>{!audited ? 'Not checked' : edge.upnp === 'available' ? 'Enabled' : 'Off or locked'}</span></div>
          <div className="kv"><span className="k">NAT-PMP</span><span className={`v ${!audited ? '' : edge.natPmp ? 'warn' : 'ok'}`}>{!audited ? 'Not checked' : edge.natPmp ? 'Answering' : 'Silent'}</span></div>
          <div className="kv"><span className="k">DHCP server</span><span className="v mono">{network.dhcpServer ?? '—'}</span></div>
          <div className="kv"><span className="k">NAT</span><span className="v">{nat.text}</span></div>
        </div>
        <div className="card-sub" style={{ marginBottom: 12 }}>{audited ? nat.hint : 'Not audited yet.'}{edge.upnp === 'available' ? ' UPnP lets any program on your network open ports without asking; disable it in the router unless a game console or app needs it.' : ''}</div>
        {edge.error && <div className="banner" style={{ marginBottom: 14 }}><Icon name="threat" size={14}/>{edge.error}</div>}
        {edge.mappings.length === 0 ? (
          <div className="empty">{edge.upnp === 'available' ? 'No ports are forwarded from the internet. Nice.' : edge.checkedAt ? 'The router does not allow UPnP queries, so forwarded ports cannot be listed. Check its port-forwarding page.' : 'Run an audit to see which ports your router forwards from the internet.'}</div>
        ) : (
          <table className="cve-table">
            <thead><tr><th>Internet</th><th>Forwards to</th><th>Device</th><th>Description</th><th>Lease</th><th>Risk</th><th></th></tr></thead>
            <tbody>
              {edge.mappings.map((m) => (
                <tr key={`${m.protocol}|${m.externalPort}|${m.remoteHost}`} onClick={() => m.internalMac && nav.openDevice(m.internalMac)} style={{ cursor: m.internalMac ? 'pointer' : 'default' }}>
                  <td className="mono">{m.protocol} {m.externalPort}{m.remoteHost ? <span style={{ color: 'var(--ink-mute)' }}> from {m.remoteHost}</span> : null}</td>
                  <td className="mono">{m.internalClient}:{m.internalPort}</td>
                  <td>{m.device ?? <span style={{ color: 'var(--ink-mute)' }}>unknown device</span>}</td>
                  <td style={{ maxWidth: 260, color: 'var(--ink-dim)' }}>{m.description || '—'}</td>
                  <td className="mono" style={{ fontSize: 11.5, color: 'var(--ink-mute)' }}>{m.leaseSec ? `${Math.round(m.leaseSec / 60)} min` : 'permanent'}{m.enabled ? '' : ' · disabled'}</td>
                  <td>{m.risky ? <span className="sev high">Risky</span> : <span className="sev low">Review</span>}</td>
                  <td>{m.internalMac ? <Icon name="chevron" size={12}/> : null}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div className="settings-grid">
        <div className="card">
          <div className="card-head">
            <div>
              <div className="card-title">Router advisories</div>
              <div className="card-sub">{intel.kevUpdatedAt ? `CISA Known Exploited Vulnerabilities · ${intel.kevCount} entries · updated ${relTime(intel.kevUpdatedAt, now)}` : 'CISA Known Exploited Vulnerabilities'}</div>
            </div>
            <button className="btn" disabled={intel.updating} onClick={() => call(api?.intel.updateKev())}><Icon name="download" size={12}/>{intel.updating ? 'Updating…' : intel.kevUpdatedAt ? 'Update' : 'Download'}</button>
          </div>
          {intel.error && <div className="banner" style={{ marginBottom: 12 }}><Icon name="threat" size={14}/>{intel.error}</div>}
          {!intel.kevUpdatedAt ? (
            <div className="empty">Download the catalog (one request to www.cisa.gov) to check your router model and scan findings against vulnerabilities attackers are actively exploiting.</div>
          ) : edge.advisories.length === 0 ? (
            <div className="empty">{edge.router ? `No actively exploited vulnerabilities match ${routerName || 'your router'}.` : 'Your router did not identify its model, so it cannot be matched.'}</div>
          ) : (
            <div className="side-list">
              {edge.advisories.map((a) => (
                <div key={a.cve} className="side-row" style={{ alignItems: 'flex-start' }}>
                  <div className="dotwrap"><span className={`dot ${a.ransomware ? 'red' : 'amber'}`}></span></div>
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div className="name"><span className="mono">{a.cve}</span> · {a.name}</div>
                    <div className="meta">{a.vendorProject} {a.product} · added {a.dateAdded}{a.ransomware ? ' · used in ransomware campaigns' : ''}</div>
                    <div className="meta" style={{ marginTop: 4 }}>{a.requiredAction}</div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-head">
            <div>
              <div className="card-title">Tripwires</div>
              <div className="card-sub">{canary.boundIp ? `Decoy ports on ${canary.boundIp}: ${canary.listening.join(', ') || 'none'}` : 'Decoy listeners on this computer'}</div>
            </div>
            <button className="btn" onClick={() => nav.go('settings')}><Icon name="cog" size={12}/>Configure</button>
          </div>
          {canary.failed.length > 0 && <div className="card-sub" style={{ marginBottom: 10 }}>Skipped: {canary.failed.map((f) => `${f.port} (${f.reason})`).join(', ')}</div>}
          {canary.hits.length === 0 ? (
            <div className="empty">{settings.canary.enabled ? 'No device has touched a tripwire. Any connection here means something on your network is probing it.' : 'Turn on tripwires in Settings to catch devices scanning your network.'}</div>
          ) : (
            <div className="side-list" style={{ maxHeight: 300, overflow: 'auto' }}>
              {canary.hits.map((h, i) => (
                <div key={`${h.ts}-${i}`} className="side-row" onClick={() => h.mac && nav.openDevice(h.mac)}>
                  <div className="dotwrap"><span className="dot red"></span></div>
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div className="name">{h.device ?? h.ip}</div>
                    <div className="meta mono">{h.ip} → port {h.port} · {relTime(h.ts, now)}</div>
                  </div>
                  {h.mac && <Icon name="chevron" size={12}/>}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
