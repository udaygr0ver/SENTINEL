import React, { useState } from 'react';
import { BarChart3, ChevronDown, ChevronRight, Swords } from 'lucide-react';
import { api } from '../api';
import type { BenchmarkReport, EmulationReport } from '../types';
import { CodeBlock } from './MarkdownView';

export const BenchmarkEmulationView: React.FC = () => {
  const [useRag, setUseRag] = useState(true);
  const [loadingBench, setLoadingBench] = useState(false);
  const [loadingEmu, setLoadingEmu] = useState(false);
  const [benchmark, setBenchmark] = useState<BenchmarkReport | null>(null);
  const [emulation, setEmulation] = useState<EmulationReport | null>(null);
  const [expandedRule, setExpandedRule] = useState<string | null>(null);

  const handleBenchmark = async () => {
    setLoadingBench(true);
    try {
      const rep = await api.runBenchmark(useRag);
      setBenchmark(rep);
    } finally {
      setLoadingBench(false);
    }
  };

  const handleEmulation = async () => {
    setLoadingEmu(true);
    try {
      const emu = await api.runEmulation();
      setEmulation(emu);
    } finally {
      setLoadingEmu(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div className="hero-header">
        <div>
          <h1 className="hero-h1">Quantitative Benchmark &amp; Adversary Emulation</h1>
          <p className="hero-desc">
            Reproducible evaluation across BOTS, Linux, CloudTrail, and DARPA scenarios plus closed-loop Sigma containment replay across 5 MITRE ATT&amp;CK techniques.
          </p>
        </div>
        <span className="status-pill online">EVALUATION HARNESS</span>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: '14px' }}>
        <div className="panel-card">
          <div className="panel-card-header">
            <h3 className="panel-title"><BarChart3 size={16} color="#38bdf8" /> Multi-Domain Detection Benchmark</h3>
          </div>
          <label style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '0.84rem', color: 'var(--text-secondary)', marginBottom: '12px', cursor: 'pointer' }}>
            <input type="checkbox" checked={useRag} onChange={(e) => setUseRag(e.target.checked)} />
            Include ChromaDB MITRE ATT&amp;CK RAG Enrichment
          </label>
          <button type="button" className="btn btn-primary" disabled={loadingBench} onClick={handleBenchmark}>
            <BarChart3 size={15} />
            {loadingBench ? 'Evaluating 4 Scenarios...' : 'Run Quantitative Benchmark'}
          </button>
        </div>

        <div className="panel-card">
          <div className="panel-card-header">
            <h3 className="panel-title"><Swords size={16} color="#f59e0b" /> Closed-Loop Adversary Emulation</h3>
          </div>
          <p style={{ color: 'var(--text-secondary)', fontSize: '0.83rem', margin: '0 0 12px 0' }}>
            Safely emulates 5 ATT&amp;CK techniques, auto-generates Sigma containment rules, and verifies blocking on telemetry replay.
          </p>
          <button type="button" className="btn btn-primary" disabled={loadingEmu} onClick={handleEmulation}>
            <Swords size={15} />
            {loadingEmu ? 'Running Replay Harness...' : 'Run Closed-Loop Adversary Emulation'}
          </button>
        </div>
      </div>

      {benchmark && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
          <div className="kpi-grid" style={{ gridTemplateColumns: 'repeat(4, minmax(0, 1fr))' }}>
            <div className="kpi-card">
              <div className="kpi-label">Avg IOC F1</div>
              <div className="kpi-value" style={{ color: '#22d3ee' }}>{(benchmark.avg_ioc_f1 * 100).toFixed(1)}%</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Hybrid TTP Recall</div>
              <div className="kpi-value" style={{ color: '#c4b5fd' }}>{(benchmark.avg_ttp_recall * 100).toFixed(1)}%</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Causality Fidelity</div>
              <div className="kpi-value" style={{ color: '#34d399' }}>{(benchmark.avg_causality_fidelity * 100).toFixed(1)}%</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Avg Det/RAG Latency</div>
              <div className="kpi-value" style={{ color: '#fbbf24' }}>{benchmark.avg_latency_seconds.toFixed(2)}s</div>
            </div>
          </div>

          <div className="panel-card">
            <div className="panel-card-header">
              <h3 className="panel-title">Sigma-Only vs. Hybrid RAG Technique Recall</h3>
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', marginBottom: '16px' }}>
              {benchmark.results.map((r) => (
                <div key={r.scenario} style={{ display: 'grid', gridTemplateColumns: '260px 1fr', gap: '12px', alignItems: 'center' }}>
                  <div style={{ fontSize: '0.78rem', color: '#cbd5e1', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }} title={r.scenario}>
                    {r.scenario}
                  </div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '5px' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                      <div style={{ flex: 1, height: '10px', borderRadius: '4px', background: '#090e1a', overflow: 'hidden' }}>
                        <div style={{ width: `${Math.round(r.sigma_ttp_recall * 100)}%`, minWidth: '6px', height: '100%', borderRadius: '4px', background: '#38bdf8' }} />
                      </div>
                      <span className="mono" style={{ fontSize: '0.72rem', color: '#94a3b8', whiteSpace: 'nowrap', minWidth: '86px' }}>
                        Sigma {(r.sigma_ttp_recall * 100).toFixed(0)}%
                      </span>
                    </div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                      <div style={{ flex: 1, height: '10px', borderRadius: '4px', background: '#090e1a', overflow: 'hidden' }}>
                        <div style={{ width: `${Math.round(r.hybrid_ttp_recall * 100)}%`, minWidth: '6px', height: '100%', borderRadius: '4px', background: '#10b981' }} />
                      </div>
                      <span className="mono" style={{ fontSize: '0.72rem', color: '#6ee7b7', whiteSpace: 'nowrap', minWidth: '86px' }}>
                        Hybrid {(r.hybrid_ttp_recall * 100).toFixed(0)}%
                      </span>
                    </div>
                  </div>
                </div>
              ))}
            </div>

            <div style={{ overflowX: 'auto' }}>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Scenario</th>
                    <th>Artifacts</th>
                    <th>IOC F1</th>
                    <th>Sigma TTP Rec</th>
                    <th>Hybrid TTP Rec</th>
                    <th>Causality</th>
                    <th>Latency</th>
                  </tr>
                </thead>
                <tbody>
                  {benchmark.results.map((r) => (
                    <tr key={r.scenario}>
                      <td style={{ fontWeight: 600 }}>{r.scenario}</td>
                      <td className="mono">{r.artifacts_parsed}</td>
                      <td className="mono">{r.ioc_f1.toFixed(2)}</td>
                      <td className="mono">{r.sigma_ttp_recall.toFixed(2)}</td>
                      <td className="mono" style={{ color: '#34d399', fontWeight: 700 }}>{r.hybrid_ttp_recall.toFixed(2)}</td>
                      <td className="mono">{r.causality_fidelity.toFixed(2)}</td>
                      <td className="mono">{r.latency_seconds.toFixed(4)}s</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {emulation && (
        <div className="panel-card">
          <div className="panel-card-header">
            <h3 className="panel-title">Closed-Loop Emulation Verification</h3>
            <span className="status-pill online">
              {emulation.verified_contained}/{emulation.techniques_emulated} ({(emulation.containment_rate * 100).toFixed(0)}% CONTAINED)
            </span>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
            {emulation.results.map((row) => {
              const isOpen = expandedRule === row.technique_id;
              return (
                <div key={row.technique_id} style={{ border: '1px solid var(--border-subtle)', borderRadius: '8px', background: '#070b14' }}>
                  <button
                    type="button"
                    onClick={() => setExpandedRule(isOpen ? null : row.technique_id)}
                    style={{
                      width: '100%',
                      padding: '10px 14px',
                      background: 'transparent',
                      border: 'none',
                      color: '#f1f5f9',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      cursor: 'pointer',
                      fontSize: '0.84rem',
                      fontWeight: 600,
                    }}
                  >
                    <span style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                      {isOpen ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
                      <span className="chip chip-ok">VERIFIED</span>
                      <span className="mono" style={{ color: '#38bdf8' }}>{row.technique_id}</span>
                      <span>{row.technique_name}</span>
                    </span>
                    <span className="mono" style={{ fontSize: '0.76rem', color: 'var(--text-secondary)' }}>
                      Replay Hits: {row.generated_rule_hits_on_replay}
                    </span>
                  </button>
                  {isOpen && (
                    <div style={{ padding: '0 14px 12px 14px', borderTop: '1px solid var(--border-subtle)' }}>
                      <div style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', marginTop: '8px' }}>
                        Blocked IOCs: <code className="mono">{row.blocked_iocs.join(', ')}</code>
                      </div>
                      <CodeBlock lang="yaml" code={row.sigma_yaml} />
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
};
