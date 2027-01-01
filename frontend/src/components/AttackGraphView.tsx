import React, { useMemo, useRef, useState } from 'react';
import { Download, Maximize2, RotateCcw, ZoomIn, ZoomOut } from 'lucide-react';
import { downloadTextFile } from '../api';
import type { ForensicArtifact } from '../types';

type NodeGroup = 'Host' | 'User' | 'IOC' | 'Scan';

interface GraphNode {
  id: string;
  label: string;
  fullLabel: string;
  group: NodeGroup;
  color: string;
  x: number;
  y: number;
  linkedArtifacts: ForensicArtifact[];
}

interface GraphEdge {
  src: string;
  dst: string;
  label: string;
  isAlert: boolean;
}

const EDGE_LABELS: Record<string, string> = {
  PCAP_DNS: 'DNS',
  PCAP_DNS_TUNNEL: 'Tunnel Alert',
  PCAP_HTTP: 'HTTP',
  PCAP_C2_BEACON: 'C2 Beacon',
  EVTX_4688: 'Executed',
  EVTX_4624: 'Logon',
  EVTX_4625: 'Logon Fail',
  EVTX_7045: 'Service',
  EVTX_4104: 'PowerShell',
  EML_HEADER: 'Sender',
  EML_URL: 'Phish URL',
  EML_ATTACHMENT: 'Attachment',
  LINUX_SYSLOG_AUTH_FAIL: 'SSH Fail',
  LINUX_SYSLOG_AUTH_SUCCESS: 'SSH Login',
  LINUX_SYSLOG_SUDO: 'Sudo Escalation',
  LINUX_SSH_BRUTEFORCE: 'Brute-Force',
  LINUX_AUDITD_EXECVE: 'Auditd Exec',
  CLOUD_AWS_CLOUDTRAIL: 'AWS API',
  CLOUD_AZURE_ACTIVITY: 'Azure Op',
  CLOUD_GCP_AUDIT: 'GCP Audit',
  CLOUD_OCI_AUDIT: 'OCI Audit',
  HOST_PROCESS: 'Process',
  HOST_NETSTAT: 'Socket',
  HOST_MACOS_UNIFIED_LOG: 'macOS Log',
  HOST_LINUX_JOURNAL: 'Linux Journal',
  EVTX_1102: 'Log Cleared',
  EVTX_104: 'Log Cleared',
  EVTX_4698: 'Sched Task',
  EVTX_4648: 'Explicit Logon',
  EVTX_4720: 'User Created',
  EVTX_4732: 'Group Modified',
  EVTX_SYSMON_1: 'Sysmon Exec',
  EVTX_SYSMON_3: 'Sysmon Net',
  EVTX_SYSMON_11: 'Sysmon File',
  EVTX_SYSMON_22: 'Sysmon DNS',
  PCAP_LATERAL: 'Lateral Move',
  PCAP_TLS_SNI: 'TLS SNI/JA3',
  PCAP_TLS_JA3S: 'TLS JA3S',
  PCAP_PAYLOAD_DROP: 'Payload Drop',
  EML_SPOOF: 'Sender Spoof',
  EML_PHISH_LINK: 'Deceptive Link',
  MEM_CMDLINE: 'RAM Cmdline',
  MEM_LINUX_BASH: 'RAM Bash',
  MEM_LINUX_SOCKSTAT: 'RAM Socket',
  CSV_LOG: 'CSV Log',
  SYSLOG_CEF: 'CEF Alert',
  SYSLOG_LEEF: 'LEEF Alert',
  HOST_WIN_SECURITY: 'Win Event',
  SIGMA_MATCH: 'Sigma Alert',
  YARA_MATCH: 'YARA Match',
  SYSLOG_LIVE: 'Syslog',
  WEBHOOK_LIVE: 'Webhook',
  K8S_AUDIT: 'K8s Audit',
  ZEEK_CONN: 'Zeek Conn',
  ZEEK_DNS: 'Zeek DNS',
  ZEEK_HTTP: 'Zeek HTTP',
  IDP_OKTA: 'Okta Auth',
  IDP_M365: 'M365 Auth',
  IDP_GITHUB: 'GitHub Audit',
  SURICATA_ALERT: 'Suricata Alert',
  SURICATA_DNS: 'Suricata DNS',
  SURICATA_HTTP: 'Suricata HTTP',
  SURICATA_TLS: 'Suricata TLS',
  SURICATA_FLOW: 'Suricata Flow',
  OSQUERY_EVENT: 'osquery Telemetry',
  BINARY_PE: 'PE Binary',
  BINARY_ELF: 'ELF Binary',
  BINARY_MACHO: 'Mach-O Binary',
  BINARY_TRIAGE: 'Binary Triage',
  BINARY_STRINGS: 'Binary IOC',
  HOST_PERSISTENCE: 'Persistence',
  HOST_SHELL_HISTORY: 'Shell History',
  BROWSER_HISTORY: 'Browser Visit',
  BROWSER_DOWNLOAD: 'Browser Download',
  'login/execute': 'Session',
  detected: 'Matched',
};

function shortLabel(val: string, max = 20): string {
  if (val.length <= max) return val;
  return `${val.slice(0, 10)}…${val.slice(-(max - 11))}`;
}

export const AttackGraphView: React.FC<{ artifacts: ForensicArtifact[] }> = ({ artifacts }) => {
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [filterGroup, setFilterGroup] = useState<NodeGroup | 'ALL'>('ALL');
  const [zoom, setZoom] = useState(1);
  const svgRef = useRef<SVGSVGElement | null>(null);

  const { nodes, edges, hasMidColumn, pivots, multiHopChains } = useMemo(() => {
    const nodeMap = new Map<string, Omit<GraphNode, 'x' | 'y'>>();
    const edgeList: GraphEdge[] = [];
    const seenEdges = new Set<string>();

    const ensureNode = (
      id: string,
      fullLabel: string,
      group: NodeGroup,
      color: string,
      art: ForensicArtifact,
    ) => {
      const existing = nodeMap.get(id);
      if (existing) {
        if (!existing.linkedArtifacts.includes(art)) {
          existing.linkedArtifacts.push(art);
        }
        return;
      }
      nodeMap.set(id, {
        id,
        label: shortLabel(fullLabel),
        fullLabel,
        group,
        color,
        linkedArtifacts: [art],
      });
    };

    const addEdge = (src: string, dst: string, rawType: string, isAlert = false) => {
      const key = `${src}=>${dst}`;
      if (seenEdges.has(key) || !nodeMap.has(src) || !nodeMap.has(dst)) return;
      seenEdges.add(key);
      edgeList.push({
        src,
        dst,
        label: EDGE_LABELS[rawType] ?? rawType.slice(0, 14),
        isAlert,
      });
    };

    for (const a of artifacts) {
      const validHost = a.host && !['UNKNOWN', 'SCAN'].includes(a.host);
      const validUser = a.user && !['UNKNOWN', 'SYSTEM', 'NETWORK'].includes(a.user);

      if (validHost && a.host) {
        ensureNode(`host:${a.host}`, a.host, 'Host', '#38bdf8', a);
      }
      if (validUser && a.user) {
        ensureNode(`user:${a.user}`, a.user, 'User', '#10b981', a);
        if (validHost && a.host) {
          addEdge(`host:${a.host}`, `user:${a.user}`, 'login/execute');
        }
      }
      if (a.ioc_detected) {
        const iocId = `ioc:${a.ioc_detected}`;
        ensureNode(iocId, a.ioc_detected, 'IOC', '#f43f5e', a);
        if (validUser && a.user) {
          addEdge(`user:${a.user}`, iocId, a.source_type, true);
        } else if (validHost && a.host) {
          addEdge(`host:${a.host}`, iocId, a.source_type, true);
        } else {
          ensureNode('scan:global', 'Global Scan', 'Scan', '#f59e0b', a);
          addEdge('scan:global', iocId, 'detected', true);
        }
      }
    }

    const leftGroup: Omit<GraphNode, 'x' | 'y'>[] = [];
    const midGroup: Omit<GraphNode, 'x' | 'y'>[] = [];
    const rightGroup: Omit<GraphNode, 'x' | 'y'>[] = [];

    for (const n of nodeMap.values()) {
      if (n.group === 'Host' || n.group === 'Scan') leftGroup.push(n);
      else if (n.group === 'User') midGroup.push(n);
      else rightGroup.push(n);
    }

    const hasMid = midGroup.length > 0;
    const columns = hasMid ? [leftGroup, midGroup, rightGroup] : [leftGroup, rightGroup];
    const xCoords = hasMid ? [145, 470, 815] : [200, 740];
    const maxCol = Math.max(...columns.map((c) => c.length), 1);
    const height = Math.max(460, maxCol * 84 + 90);

    const positioned: GraphNode[] = [];
    columns.forEach((col, colIdx) => {
      const step = height / (col.length + 1);
      col.forEach((n, rowIdx) => {
        positioned.push({
          ...n,
          x: xCoords[colIdx],
          y: step * (rowIdx + 1),
        });
      });
    });

    const adj = new Map<string, Set<string>>();
    const dirAdj = new Map<string, Set<string>>();
    for (const e of edgeList) {
      if (!adj.has(e.src)) adj.set(e.src, new Set());
      if (!adj.has(e.dst)) adj.set(e.dst, new Set());
      adj.get(e.src)!.add(e.dst);
      adj.get(e.dst)!.add(e.src);
      if (!dirAdj.has(e.src)) dirAdj.set(e.src, new Set());
      dirAdj.get(e.src)!.add(e.dst);
    }

    const pivots = Array.from(nodeMap.values())
      .map((n) => ({
        id: n.id,
        label: n.fullLabel,
        group: n.group,
        degree: adj.get(n.id)?.size || 0,
      }))
      .sort((a, b) => b.degree - a.degree || a.label.localeCompare(b.label))
      .slice(0, 5);

    const multiHopChains: Array<{ hops: string[]; nodeIds: string[]; kind: string }> = [];
    const seenChain = new Set<string>();
    for (const n of nodeMap.values()) {
      if (n.group !== 'Host') continue;
      for (const midId of dirAdj.get(n.id) || []) {
        for (const leafId of dirAdj.get(midId) || []) {
          if (leafId === n.id) continue;
          const mNode = nodeMap.get(midId);
          const lNode = nodeMap.get(leafId);
          if (!mNode || !lNode) continue;
          const k = `${n.id}->${midId}->${leafId}`;
          if (!seenChain.has(k)) {
            seenChain.add(k);
            multiHopChains.push({
              hops: [n.fullLabel, mNode.fullLabel, lNode.fullLabel],
              nodeIds: [n.id, midId, leafId],
              kind: 'Host → User → IOC',
            });
          }
          for (const peerId of adj.get(leafId) || []) {
            if (peerId !== n.id && peerId.startsWith('host:')) {
              const pNode = nodeMap.get(peerId);
              if (!pNode) continue;
              const lk = `${k}->${peerId}`;
              if (!seenChain.has(lk)) {
                seenChain.add(lk);
                multiHopChains.push({
                  hops: [n.fullLabel, mNode.fullLabel, lNode.fullLabel, pNode.fullLabel],
                  nodeIds: [n.id, midId, leafId, peerId],
                  kind: 'Cross-Host Lateral Pivot',
                });
              }
            }
          }
        }
      }
    }

    return {
      nodes: positioned,
      edges: edgeList,
      hasMidColumn: hasMid,
      pivots,
      multiHopChains: multiHopChains.slice(0, 8),
    };
  }, [artifacts]);

  const filteredNodes = useMemo(
    () => (filterGroup === 'ALL' ? nodes : nodes.filter((n) => n.group === filterGroup)),
    [nodes, filterGroup],
  );
  const visibleSet = new Set(filteredNodes.map((n) => n.id));
  const nodeLookup = new Map(nodes.map((n) => [n.id, n]));
  const selectedNode = selectedId ? nodeLookup.get(selectedId) ?? null : null;
  const svgHeight = Math.max(460, ...nodes.map((n) => n.y + 65));

  if (nodes.length === 0) {
    return (
      <div className="panel-card" style={{ color: 'var(--text-secondary)' }}>
        No host, user, or IOC relationship nodes could be extracted from these artifacts.
      </div>
    );
  }

  let skipIdx = 0;

  return (
    <div
      style={{
        display: 'grid',
        gridTemplateColumns: selectedNode ? 'minmax(0, 1fr) 310px' : 'minmax(0, 1fr)',
        gap: '14px',
        alignItems: 'start',
      }}
    >
      <div className="panel-card" style={{ padding: '14px', minWidth: 0 }}>
        <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: '10px', marginBottom: '12px' }}>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
            {(['ALL', 'Host', 'User', 'IOC', 'Scan'] as const).map((g) => (
              <button
                key={g}
                type="button"
                className={`btn btn-sm ${filterGroup === g ? 'btn-primary' : ''}`}
                onClick={() => setFilterGroup(g)}
              >
                {g === 'ALL' ? `All Nodes (${nodes.length})` : g}
              </button>
            ))}
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
            <button type="button" className="btn btn-sm" onClick={() => setZoom((z) => Math.max(0.7, +(z - 0.15).toFixed(2)))} title="Zoom Out">
              <ZoomOut size={13} />
            </button>
            <span className="mono" style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', minWidth: '42px', textAlign: 'center' }}>
              {Math.round(zoom * 100)}%
            </span>
            <button type="button" className="btn btn-sm" onClick={() => setZoom((z) => Math.min(1.6, +(z + 0.15).toFixed(2)))} title="Zoom In">
              <ZoomIn size={13} />
            </button>
            <button type="button" className="btn btn-sm" onClick={() => { setZoom(1); setSelectedId(null); setFilterGroup('ALL'); }} title="Reset">
              <RotateCcw size={13} />
            </button>
            <button
              type="button"
              className="btn btn-sm"
              title="Export Attack Graph as SVG"
              onClick={() => {
                if (!svgRef.current) return;
                const xml = new XMLSerializer().serializeToString(svgRef.current);
                downloadTextFile('sentinel_attack_graph.svg', xml, 'image/svg+xml');
              }}
            >
              <Download size={12} /> SVG
            </button>
          </div>
        </div>

        <div style={{ overflow: 'auto', borderRadius: '10px', background: '#070b14', border: '1px solid var(--border-subtle)', maxHeight: '620px' }}>
          <svg
            ref={svgRef}
            viewBox={`0 0 960 ${svgHeight}`}
            style={{
              width: zoom === 1 ? '100%' : `${Math.round(zoom * 100)}%`,
              minWidth: '640px',
              height: 'auto',
              display: 'block',
            }}
          >
            <defs>
              <marker id="arrow-muted" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b" />
              </marker>
              <marker id="arrow-alert" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#f43f5e" />
              </marker>
              <marker id="arrow-active" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#10b981" />
              </marker>
            </defs>

            {edges.map((e, idx) => {
              if (!visibleSet.has(e.src) || !visibleSet.has(e.dst)) return null;
              const s = nodeLookup.get(e.src);
              const d = nodeLookup.get(e.dst);
              if (!s || !d) return null;
              const isHighlighted = selectedId === s.id || selectedId === d.id;

              const dx = d.x - s.x;
              const dy = d.y - s.y;
              const len = Math.hypot(dx, dy) || 1;
              const x1 = s.x + (dx / len) * 24;
              const y1 = s.y + (dy / len) * 24;
              const x2 = d.x - (dx / len) * 26;
              const y2 = d.y - (dy / len) * 26;

              // Arc skip-column edges smoothly above/below middle User column to avoid overlap
              const skipsMid = hasMidColumn && (s.group === 'Host' || s.group === 'Scan') && d.group === 'IOC';
              const arcOffset = skipsMid ? (skipIdx++ % 2 === 0 ? -95 : 95) : 0;
              const cx = (x1 + x2) / 2;
              const cy = Math.max(24, Math.min(svgHeight - 24, (y1 + y2) / 2 + arcOffset));

              const mx = skipsMid ? 0.25 * x1 + 0.5 * cx + 0.25 * x2 : (x1 + x2) / 2;
              const my = skipsMid ? 0.25 * y1 + 0.5 * cy + 0.25 * y2 : (y1 + y2) / 2;
              const dPath = skipsMid ? `M ${x1} ${y1} Q ${cx} ${cy} ${x2} ${y2}` : `M ${x1} ${y1} L ${x2} ${y2}`;

              return (
                <g key={`${e.src}-${e.dst}-${idx}`}>
                  <path
                    d={dPath}
                    fill="none"
                    stroke={isHighlighted ? '#10b981' : e.isAlert ? 'rgba(244, 63, 94, 0.55)' : 'rgba(148, 163, 184, 0.42)'}
                    strokeWidth={isHighlighted ? 2.4 : 1.5}
                    markerEnd={isHighlighted ? 'url(#arrow-active)' : e.isAlert ? 'url(#arrow-alert)' : 'url(#arrow-muted)'}
                  />
                  <rect x={mx - 38} y={my - 9} width={76} height={18} rx={4} fill="#0b1220" stroke="rgba(148,163,184,0.24)" />
                  <text x={mx} y={my + 3.5} textAnchor="middle" fill={isHighlighted ? '#6ee7b7' : e.isAlert ? '#fda4af' : '#cbd5e1'} fontSize="9.5" fontFamily="monospace">
                    {e.label}
                  </text>
                </g>
              );
            })}

            {filteredNodes.map((n) => {
              const isSel = selectedId === n.id;
              return (
                <g
                  key={n.id}
                  onClick={() => setSelectedId(isSel ? null : n.id)}
                  style={{ cursor: 'pointer' }}
                >
                  {isSel && (
                    <circle cx={n.x} cy={n.y} r={26} fill="none" stroke="#10b981" strokeWidth="2.2" strokeDasharray="4 3" />
                  )}
                  <circle
                    cx={n.x}
                    cy={n.y}
                    r={19}
                    fill="#0a1120"
                    stroke={n.color}
                    strokeWidth={isSel ? 2.8 : 2}
                  />
                  <text x={n.x} y={n.y + 3.5} textAnchor="middle" fill={n.color} fontSize="9" fontWeight="700" fontFamily="monospace">
                    {n.group.slice(0, 4).toUpperCase()}
                  </text>
                  <rect
                    x={n.x - 68}
                    y={n.y + 23}
                    width={136}
                    height={19}
                    rx={4}
                    fill="rgba(7, 11, 20, 0.94)"
                    stroke={isSel ? n.color : 'rgba(148, 163, 184, 0.22)'}
                  />
                  <text x={n.x} y={n.y + 36} textAnchor="middle" fill="#f1f5f9" fontSize="10.5" fontFamily="monospace">
                    {n.label}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>

        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '16px', marginTop: '10px', fontSize: '0.76rem', color: 'var(--text-secondary)' }}>
          <span><strong style={{ color: '#38bdf8' }}>● HOST</strong> Endpoints &amp; Servers</span>
          <span><strong style={{ color: '#10b981' }}>● USER</strong> Identities &amp; Accounts</span>
          <span><strong style={{ color: '#f43f5e' }}>● IOC</strong> Threat Indicators (Click any node to inspect)</span>
          <span><strong style={{ color: '#f59e0b' }}>● SCAN</strong> Global YARA/Sigma Matches</span>
        </div>

        {(pivots.length > 0 || multiHopChains.length > 0) && (
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '12px', marginTop: '12px' }}>
            {pivots.length > 0 && (
              <div style={{ padding: '10px 12px', borderRadius: '8px', background: '#080e1c', border: '1px solid var(--border-subtle)' }}>
                <div style={{ fontSize: '0.76rem', fontWeight: 700, color: '#e2e8f0', marginBottom: '6px' }}>
                  Top Centrality Pivot Hubs
                </div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
                  {pivots.map((p) => (
                    <button
                      key={p.id}
                      type="button"
                      className="btn btn-sm"
                      onClick={() => setSelectedId(p.id)}
                      title={`Select ${p.label}`}
                    >
                      <span className="mono">{shortLabel(p.label, 22)}</span>
                      <span style={{ opacity: 0.72 }}>deg:{p.degree}</span>
                    </button>
                  ))}
                </div>
              </div>
            )}
            {multiHopChains.length > 0 && (
              <div style={{ padding: '10px 12px', borderRadius: '8px', background: '#080e1c', border: '1px solid var(--border-subtle)' }}>
                <div style={{ fontSize: '0.76rem', fontWeight: 700, color: '#e2e8f0', marginBottom: '6px' }}>
                  Detected Multi-Hop Chains ({multiHopChains.length})
                </div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '5px', fontSize: '0.74rem' }}>
                  {multiHopChains.slice(0, 5).map((c, idx) => (
                    <button
                      key={idx}
                      type="button"
                      onClick={() => setSelectedId(c.nodeIds[0])}
                      style={{
                        textAlign: 'left',
                        background: 'rgba(15, 23, 42, 0.7)',
                        border: '1px solid rgba(148,163,184,0.16)',
                        borderRadius: '6px',
                        padding: '5px 8px',
                        color: '#cbd5e1',
                        cursor: 'pointer',
                      }}
                    >
                      <span className="chip" style={{ marginRight: '6px' }}>{c.kind}</span>
                      <span className="mono">{c.hops.map((h) => shortLabel(h, 16)).join(' -> ')}</span>
                    </button>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      {selectedNode && (
        <div className="panel-card" style={{ minWidth: 0 }}>
          <div className="panel-card-header">
            <h4 className="panel-title">
              <Maximize2 size={15} color={selectedNode.color} />
              Node Inspector
            </h4>
            <button type="button" className="btn btn-sm" onClick={() => setSelectedId(null)}>Close</button>
          </div>
          <div style={{ marginBottom: '12px' }}>
            <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>{selectedNode.group}</div>
            <div className="mono" style={{ fontSize: '0.84rem', color: '#ffffff', wordBreak: 'break-all', marginTop: '3px' }}>
              {selectedNode.fullLabel}
            </div>
          </div>
          <div style={{ fontSize: '0.76rem', color: 'var(--text-secondary)', marginBottom: '8px' }}>
            Linked Forensic Events ({selectedNode.linkedArtifacts.length})
          </div>
          <div style={{ maxHeight: '420px', overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: '8px' }}>
            {selectedNode.linkedArtifacts.slice(0, 25).map((art, i) => (
              <div key={i} style={{ padding: '9px', borderRadius: '8px', background: '#070b14', border: '1px solid var(--border-subtle)' }}>
                <div className="mono" style={{ fontSize: '0.7rem', color: '#38bdf8', wordBreak: 'break-word' }}>
                  {art.timestamp} • {art.source_type}
                </div>
                <div style={{ fontSize: '0.78rem', color: '#e2e8f0', marginTop: '4px', wordBreak: 'break-word' }}>
                  {art.details}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
