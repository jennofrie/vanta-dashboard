import { useMemo, useState } from 'react'
import { Icon } from '../components/Icon'
import { Sparkline } from '../components/charts'
import { useVanta } from '../context'
import { useNav } from '../nav'
import { buildTopology, pathEdges, WAN_ID } from '../topology'
import { relTime } from '../format'
import type { NetworkNode } from '@shared/types'

type Mode = 'Live' | 'Path' | 'Heatmap'

/** Risk 0–100 → node colour class for Heatmap mode. */
function heat(n: NetworkNode): NetworkNode['state'] {
  if (n.kind === 'wan') return 'blue'
  if (n.risk >= 40) return 'red'
  if (n.risk >= 10) return 'warn'
  return 'ok'
}

export function NetworkView() {
  const { devices, stats, threats, scan, network, now } = useVanta()
  const nav = useNav()
  const graph = useMemo(() => buildTopology(devices), [devices])
  const NODES = graph.nodes
  const EDGES = graph.edges
  const [mode, setMode] = useState<Mode>('Live')
  const [onlineOnly, setOnlineOnly] = useState(false)
  const [selected, setSelected] = useState<string | null>(null)
  const byMac = useMemo(() => new Map(devices.map((d) => [d.mac, d])), [devices])
  const sel = NODES.find((n) => n.id === selected) ?? NODES[0] ?? null
  const selDevice = sel ? byMac.get(sel.id) ?? null : null
  const path = mode === 'Path' ? pathEdges(graph, sel?.id ?? null) : new Set<string>()
  const listNodes = NODES.filter((n) => !onlineOnly || n.kind === 'wan' || byMac.get(n.id)?.online)
  const openPorts = sel ? scan.hosts.find((h) => h.mac === sel.id)?.openPorts.map((p) => p.port) ?? null : null
  const online = devices.filter((d) => d.online).length
  const stateOf = (n: NetworkNode) => (mode === 'Heatmap' ? heat(n) : n.state)

  return (
    <div className="content fade-in">
      <div className="vuln-grid">
        <div className="stat"><div className="num">{devices.length}</div><div className="lbl">Devices</div><div className="trend">{online} online</div><div className="micro"><Sparkline data={stats.deviceHistory} color="var(--lime)"/></div></div>
        <div className="stat"><div className="num">{stats.rxMbps}<span style={{ fontSize: 13, color: "var(--ink-mute)" }}> Mb/s</span></div><div className="lbl">Ingress</div><div className="trend">this host</div><div className="micro"><Sparkline data={stats.rxHistory} color="var(--blue)"/></div></div>
        <div className="stat"><div className="num">{stats.txMbps}<span style={{ fontSize: 13, color: "var(--ink-mute)" }}> Mb/s</span></div><div className="lbl">Egress</div><div className="trend">this host</div><div className="micro"><Sparkline data={stats.txHistory} color="var(--amber)"/></div></div>
        <div className="stat"><div className="num">{threats.activeCount}</div><div className="lbl">Anomalies</div><div className="trend">open critical/high · 12h trend</div><div className="micro"><Sparkline data={stats.eventHistory} color="var(--red)"/></div></div>
      </div>

      <div className="topology">
        <div className="card">
          <div className="card-head">
            <div>
              <div className="card-title">Network Topology</div>
              <div className="card-sub">{NODES.length} nodes · {EDGES.length} edges{network.cidr ? ` · ${network.cidr}` : ''}</div>
            </div>
            <div className="filter-bar">
              {(['Live', 'Path', 'Heatmap'] as Mode[]).map((m) => (
                <button key={m} className={`chip ${mode === m ? 'on' : ''}`} onClick={() => setMode(m)}>{m}</button>
              ))}
            </div>
          </div>
          <div className="map topo-map">
            <div className="map-grid"></div>
            <svg style={{ position: "absolute", inset: 0, width: "100%", height: "100%" }} viewBox="0 0 100 100" preserveAspectRatio="none">
              {EDGES.map(([a, b], i) => {
                const A = NODES.find((n) => n.id === a)
                const B = NODES.find((n) => n.id === b)
                if (!A || !B) return null
                const onPath = path.has(`${a}>${b}`)
                const hot = mode === 'Path' ? onPath : stateOf(A) === "red" || stateOf(B) === "red"
                const faded = mode === 'Path' && path.size > 0 && !onPath
                return (
                  <line key={i} x1={A.x} y1={A.y} x2={B.x} y2={B.y}
                    stroke={hot ? (mode === 'Path' ? "oklch(0.88 0.22 135)" : "oklch(0.70 0.22 28)") : "oklch(0.30 0.014 250)"}
                    strokeWidth="0.18"
                    strokeDasharray={hot ? "0.4 0.4" : "0"}
                    opacity={faded ? 0.25 : hot ? 0.9 : 0.7} vectorEffect="non-scaling-stroke"/>
                )
              })}
            </svg>
            {NODES.map(n => {
              const st = stateOf(n)
              const d = byMac.get(n.id)
              const dim = n.kind !== 'wan' && d && !d.online
              return (
                <div key={n.id} className={`node ${st}${dim ? ' dim' : ''}`} style={{ left: `${n.x}%`, top: `${n.y}%` }} onClick={() => setSelected(n.id)} title={`${n.label} · ${n.meta}`}>
                  {st === "red" && <><div className="pulse" style={{ width: 30, height: 30 }}></div><div className="pulse b" style={{ width: 30, height: 30 }}></div></>}
                  <div className="core" style={{ outline: n.id === sel?.id && selected ? "2px solid var(--lime)" : "none", outlineOffset: 3 }}><Icon name={n.ico} size={13}/></div>
                  <div className="label">{n.label}</div>
                </div>
              )
            })}
            <div className="map-info">
              {NODES.length === 0 ? 'Discovering devices…' : mode === 'Heatmap' ? 'Heatmap · colour = risk from latest scan' : mode === 'Path' ? `Path · ${sel?.label ?? '—'} → Internet` : `${EDGES.length} paths${graph.hidden ? ` · +${graph.hidden} not drawn` : ''}`}
            </div>
          </div>
        </div>

        <div className="card">
          <div className="card-head">
            <div>
              <div className="card-title">Nodes</div>
              <div className="card-sub">{listNodes.length} {onlineOnly ? 'online' : 'total'}</div>
            </div>
            <button className={`btn ghost`} onClick={() => setOnlineOnly(!onlineOnly)} title={onlineOnly ? 'Show all' : 'Online only'} style={onlineOnly ? { color: 'var(--lime)' } : undefined}><Icon name="filter" size={12}/></button>
          </div>
          <div className="side-list" style={{ maxHeight: 420, overflow: 'auto' }}>
            {listNodes.map(n => (
              <div key={n.id} className="side-row" onClick={() => setSelected(n.id)} style={{ background: sel?.id === n.id && selected ? "var(--bg-2)" : "" }}>
                <div className="dotwrap"><span className={`dot ${stateOf(n) === "ok" ? "" : stateOf(n) === 'warn' ? 'amber' : stateOf(n)}`}></span></div>
                <div className="conn-ico" style={{ width: 28, height: 28 }}><Icon name={n.ico} size={13}/></div>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div className="name" style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{n.label}</div>
                  <div className="meta">{n.meta}</div>
                </div>
                <Icon name="chevron" size={12}/>
              </div>
            ))}
          </div>
          <div style={{ marginTop: 16, padding: 14, borderRadius: 10, background: "var(--bg-2)", border: "1px solid var(--border)" }}>
            {sel ? (
              <>
                <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 10 }}>
                  <div className="conn-ico"><Icon name={sel.ico} size={14}/></div>
                  <div style={{ minWidth: 0 }}>
                    <div style={{ fontSize: 13, fontWeight: 600 }}>{sel.label}</div>
                    <div className="card-sub" style={{ marginTop: 1 }}>{sel.meta}</div>
                  </div>
                </div>
                {sel.id === WAN_ID ? (
                  <div className="kv-list" style={{ marginTop: 4, paddingTop: 10, gridTemplateColumns: "1fr" }}>
                    <div className="kv"><span className="k">Gateway</span><span className="v">{network.gatewayIp ?? '—'}</span></div>
                    <div className="kv"><span className="k">DNS</span><span className="v">{network.dnsServers.join(', ') || '—'}</span></div>
                    <div className="kv"><span className="k">Scope</span><span className="v">LAN only · {network.scopeSize} addresses</span></div>
                  </div>
                ) : (
                  <>
                    <div className="kv-list" style={{ marginTop: 4, paddingTop: 10, gridTemplateColumns: "1fr" }}>
                      <div className="kv"><span className="k">Status</span><span className={`v ${sel.state === "red" ? "bad" : sel.state === "warn" ? "warn" : "ok"}`}>● {sel.state === 'red' ? 'AT RISK' : sel.state === 'warn' ? 'WARN' : 'OK'}</span></div>
                      <div className="kv"><span className="k">Reachability</span><span className="v">{selDevice?.online ? `Online${selDevice.latencyMs !== null ? ` · ${selDevice.latencyMs} ms` : ''}` : `Offline · ${relTime(selDevice?.lastSeen, now)}`}</span></div>
                      <div className="kv"><span className="k">Vendor</span><span className="v">{selDevice?.vendor ?? (selDevice?.privateMac ? 'Private MAC' : '—')}</span></div>
                      <div className="kv"><span className="k">Open ports</span><span className="v">{openPorts === null ? 'Not scanned' : openPorts.join(', ') || 'None'}</span></div>
                    </div>
                    <button className="btn" style={{ marginTop: 12, width: '100%', justifyContent: 'center' }} onClick={() => nav.openDevice(sel.id)}>Device details <Icon name="chevron" size={12}/></button>
                  </>
                )}
              </>
            ) : (
              <div className="card-sub">Select a node</div>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
