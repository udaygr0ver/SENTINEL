import React, { useEffect, useMemo, useState } from 'react';
import { Download, Grid } from 'lucide-react';
import { api, downloadTextFile, extractTtps } from '../api';
import type { ForensicArtifact, KBSearchMatch } from '../types';

interface TechniqueDef {
  id: string;
  name: string;
}

interface TacticColumn {
  tactic: string;
  techniques: TechniqueDef[];
}

const MATRIX_COLUMNS: TacticColumn[] = [
  {
    tactic: 'Initial Access',
    techniques: [
      { id: 'T1566', name: 'Phishing' },
      { id: 'T1190', name: 'Exploit Public App' },
      { id: 'T1078', name: 'Valid Accounts' },
    ],
  },
  {
    tactic: 'Execution',
    techniques: [
      { id: 'T1059.001', name: 'PowerShell' },
      { id: 'T1059.004', name: 'Unix Shell' },
      { id: 'T1047', name: 'WMI Execution' },
    ],
  },
  {
    tactic: 'Persistence',
    techniques: [
      { id: 'T1098', name: 'Account Manipulation' },
      { id: 'T1543.003', name: 'Windows Service' },
      { id: 'T1053', name: 'Scheduled Task' },
      { id: 'T1037', name: 'Boot/Logon Init Script' },
      { id: 'T1136', name: 'Create Account' },
    ],
  },
  {
    tactic: 'Priv Esc',
    techniques: [
      { id: 'T1548.003', name: 'Sudo Caching/Escalation' },
      { id: 'T1609', name: 'Container Exec' },
    ],
  },
  {
    tactic: 'Defense Evasion',
    techniques: [
      { id: 'T1562.008', name: 'Disable Cloud Logs' },
      { id: 'T1070', name: 'Indicator Removal' },
      { id: 'T1027', name: 'Obfuscated Payload' },
      { id: 'T1055', name: 'Process Injection' },
    ],
  },
  {
    tactic: 'Credential Access',
    techniques: [
      { id: 'T1110', name: 'Brute Force' },
      { id: 'T1003', name: 'OS Credential Dump' },
    ],
  },
  {
    tactic: 'Lateral Movement',
    techniques: [
      { id: 'T1021.004', name: 'SSH Pivot' },
      { id: 'T1021', name: 'Remote Services' },
    ],
  },
  {
    tactic: 'Command & Control',
    techniques: [
      { id: 'T1071.004', name: 'DNS Tunneling' },
      { id: 'T1071.001', name: 'HTTP C2 Beacon' },
    ],
  },
  {
    tactic: 'Impact',
    techniques: [
      { id: 'T1490', name: 'Inhibit System Recovery' },
    ],
  },
];

function matchArtifactsForTtp(artifacts: ForensicArtifact[], ttpId: string): ForensicArtifact[] {
  const isParent = !ttpId.includes('.');
  return artifacts.filter((a) => {
    const txt = `${a.source_type} ${a.details} ${a.ioc_detected || ''}`.toUpperCase();
    return isParent ? txt.includes(ttpId) : txt.includes(ttpId);
  });
}

export const AttckMatrixView: React.FC<{
  artifacts: ForensicArtifact[];
  reportText?: string;
  summaryTexts?: string[];
  caseId?: string;
}> = ({ artifacts, reportText = '', summaryTexts = [], caseId }) => {
  const [selectedTtp, setSelectedTtp] = useState<string | null>(null);
  const [kbContext, setKbContext] = useState<KBSearchMatch[]>([]);

  useEffect(() => {
    if (!selectedTtp) {
      setKbContext([]);
      return;
    }
    let cancelled = false;
    Promise.all([
      api.searchKb(selectedTtp, 'mitigation', 3).catch(() => ({ matches: [] })),
      api.searchKb(selectedTtp, 'group', 2).catch(() => ({ matches: [] })),
    ]).then(([mitRes, grpRes]) => {
      if (!cancelled) setKbContext([...(mitRes.matches || []), ...(grpRes.matches || [])]);
    });
    return () => {
      cancelled = true;
    };
  }, [selectedTtp]);

  const detectedTtps = useMemo(() => {
    return extractTtps(artifacts, [reportText, ...summaryTexts]);
  }, [artifacts, reportText, summaryTexts]);

  const hitCounts = useMemo(() => {
    const map: Record<string, number> = {};
    for (const col of MATRIX_COLUMNS) {
      for (const tech of col.techniques) {
        const isParent = !tech.id.includes('.');
        const isHit = detectedTtps.some((d) =>
          isParent ? d === tech.id || d.startsWith(`${tech.id}.`) : d === tech.id,
        );
        if (isHit) {
          map[tech.id] = Math.max(1, matchArtifactsForTtp(artifacts, tech.id).length);
        }
      }
    }
    return map;
  }, [artifacts, detectedTtps]);

  const unmappedTtps = useMemo(() => {
    const known = new Set<string>();
    for (const col of MATRIX_COLUMNS) {
      for (const t of col.techniques) {
        known.add(t.id);
        known.add(t.id.split('.')[0]);
      }
    }
    return detectedTtps.filter((d) => !known.has(d) && !known.has(d.split('.')[0]));
  }, [detectedTtps]);

  const selectedEvidence = useMemo(
    () => (selectedTtp ? matchArtifactsForTtp(artifacts, selectedTtp) : []),
    [artifacts, selectedTtp],
  );

  return (
    <div className="panel-card">
      <div className="panel-card-header" style={{ flexWrap: 'wrap' }}>
        <h3 className="panel-title">
          <Grid size={16} color="#a78bfa" />
          MITRE ATT&amp;CK Enterprise Matrix Coverage ({detectedTtps.length} TTPs Observed)
        </h3>
        <div style={{ display: 'flex', gap: '8px', alignItems: 'center', flexWrap: 'wrap' }}>
          <span className="status-pill online">
            {Object.keys(hitCounts).length} Matrix Cells Active
          </span>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => {
              if (caseId && !caseId.startsWith('live-')) {
                api.downloadAttackLayer(caseId).catch(() => {});
                return;
              }
              const layer = {
                name: `SENTINEL Matrix (${detectedTtps.length} TTPs)`,
                versions: { attack: '15', navigator: '4.5', layer: '4.5' },
                domain: 'enterprise-attack',
                techniques: detectedTtps.map((id) => ({
                  techniqueID: id,
                  score: matchArtifactsForTtp(artifacts, id).length || 1,
                  color: '#ef4444',
                  enabled: true,
                })),
              };
              downloadTextFile('sentinel_attack_layer.json', JSON.stringify(layer, null, 2), 'application/json');
            }}
          >
            <Download size={12} /> ATT&amp;CK Navigator (.json)
          </button>
        </div>
      </div>

      <div style={{ paddingBottom: '6px' }}>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(195px, 1fr))', gap: '8px' }}>
          {MATRIX_COLUMNS.map((col) => (
            <div key={col.tactic} style={{ background: '#090f1d', border: '1px solid var(--border-subtle)', borderRadius: '9px', padding: '8px', display: 'flex', flexDirection: 'column', gap: '6px' }}>
              <div style={{ fontSize: '0.7rem', textTransform: 'uppercase', letterSpacing: '0.06em', fontWeight: 700, color: '#94a3b8', borderBottom: '1px solid var(--border-subtle)', paddingBottom: '5px' }}>
                {col.tactic}
              </div>
              {col.techniques.map((t) => {
                const count = hitCounts[t.id] || 0;
                const active = count > 0;
                const isSel = selectedTtp === t.id;
                return (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => setSelectedTtp(isSel ? null : t.id)}
                    style={{
                      textAlign: 'left',
                      padding: '7px 8px',
                      borderRadius: '6px',
                      cursor: 'pointer',
                      border: isSel
                        ? '1px solid #38bdf8'
                        : active
                        ? '1px solid rgba(244, 63, 94, 0.55)'
                        : '1px solid rgba(148, 163, 184, 0.1)',
                      background: active ? 'rgba(244, 63, 94, 0.16)' : 'rgba(15, 23, 42, 0.6)',
                      color: active ? '#fecdd3' : '#64748b',
                    }}
                  >
                    <div className="mono" style={{ fontSize: '0.68rem', fontWeight: 700, color: active ? '#fda4af' : '#64748b' }}>
                      {t.id} {active ? `• ${count}` : ''}
                    </div>
                    <div style={{ fontSize: '0.74rem', fontWeight: active ? 600 : 400, marginTop: '2px' }}>
                      {t.name}
                    </div>
                  </button>
                );
              })}
            </div>
          ))}
        </div>
      </div>

      {unmappedTtps.length > 0 && (
        <div style={{ marginTop: '12px', display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '6px' }}>
          <span style={{ fontSize: '0.76rem', color: 'var(--text-secondary)' }}>Additional ChromaDB / Report TTPs:</span>
          {unmappedTtps.map((id) => (
            <button
              key={id}
              type="button"
              className="chip chip-red"
              style={{ cursor: 'pointer', border: '1px solid rgba(244,63,94,0.4)' }}
              onClick={() => setSelectedTtp(selectedTtp === id ? null : id)}
            >
              {id}
            </button>
          ))}
        </div>
      )}

      {selectedTtp && (
        <div style={{ marginTop: '14px', padding: '12px', borderRadius: '8px', background: '#080d19', border: '1px solid rgba(56, 189, 248, 0.3)' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
            <span className="mono" style={{ fontSize: '0.82rem', fontWeight: 700, color: '#38bdf8' }}>
              Evidence Matching {selectedTtp} ({selectedEvidence.length})
            </span>
            <button type="button" className="btn btn-sm" onClick={() => setSelectedTtp(null)}>
              Close
            </button>
          </div>
          {selectedEvidence.length > 0 ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '6px', maxHeight: '220px', overflowY: 'auto' }}>
              {selectedEvidence.map((a, idx) => (
                <div key={idx} style={{ padding: '7px 9px', borderRadius: '6px', background: '#0f172a', fontSize: '0.78rem' }}>
                  <span className="mono" style={{ color: '#6ee7b7' }}>[{a.source_type}]</span>{' '}
                  <span className="mono" style={{ color: 'var(--text-muted)' }}>{a.timestamp}</span> — {a.details}
                </div>
              ))}
            </div>
          ) : (
            <p style={{ margin: 0, fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
              Technique referenced in executive narrative/summary; check Agent Summaries or Report tab for context.
            </p>
          )}
          {kbContext.length > 0 && (
            <div style={{ marginTop: '10px', paddingTop: '8px', borderTop: '1px solid var(--border-subtle)', display: 'flex', flexDirection: 'column', gap: '5px' }}>
              <div style={{ fontSize: '0.74rem', color: '#94a3b8', fontWeight: 700 }}>
                ChromaDB ATT&amp;CK Mitigations &amp; Groups Related to {selectedTtp}:
              </div>
              {kbContext.map((m) => (
                <div key={`${m.category}-${m.technique_id}`} style={{ fontSize: '0.76rem', color: '#cbd5e1', background: '#0f172a', padding: '6px 8px', borderRadius: '5px' }}>
                  <span className="chip">{m.category.toUpperCase()}</span>{' '}
                  <span className="mono" style={{ color: '#38bdf8', fontWeight: 700 }}>{m.technique_id}</span>{' '}
                  <strong>{m.name}</strong> — {m.description.slice(0, 180)}
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
