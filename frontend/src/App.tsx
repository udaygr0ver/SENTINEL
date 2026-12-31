import { useEffect, useRef, useState } from 'react';
import {
  Activity,
  BarChart3,
  BookOpen,
  CheckCircle2,
  Clock,
  Cloud,
  FolderKanban,
  KeyRound,
  Lock,
  Play,
  Radio,
  RefreshCw,
  Shield,
  ShieldCheck,
  Sparkles,
  Terminal,
  Trash2,
  UploadCloud,
} from 'lucide-react';
import { api, getAuthToken, setAuthToken } from './api';
import { BenchmarkEmulationView } from './components/BenchmarkEmulationView';
import { InvestigationResults } from './components/InvestigationResults';
import { LiveCollectorView } from './components/LiveCollectorView';
import { RemoteAcquisitionPanel } from './components/RemoteAcquisitionPanel';
import type { AuditLogEntry, CaseDetail, CaseProgress, CaseSummary, SystemStatus, WorkerJobEntry } from './types';

type NavMode = 'investigate' | 'collector' | 'cases' | 'benchmark' | 'rules';

const DAG_NODES = [
  { id: 'parser', label: '1. Parser + YARA/Sigma' },
  { id: 'endpoint_agent', label: '2a. Endpoint / Cloud' },
  { id: 'network_agent', label: '2b. Network Analyst' },
  { id: 'memory_agent', label: '2c. Memory Analyst' },
  { id: 'email_agent', label: '2d. Email Analyst' },
  { id: 'correlation', label: '3. SOC Correlation' },
  { id: 'reporter', label: '4. STIX & Report' },
  { id: 'remediation_agent', label: '5. SOAR Plan' },
  { id: 'threat_hunter_agent', label: '6. SIEM Hunts' },
  { id: 'ticketing_agent', label: '7. SOC Ticket' },
];

export default function App() {
  const [nav, setNav] = useState<NavMode>('investigate');
  const [sysStatus, setSysStatus] = useState<SystemStatus | null>(null);
  const [llmModel, setLlmModel] = useState('llama3.1');
  const [showApiKeys, setShowApiKeys] = useState(false);
  const [vtKey, setVtKey] = useState('');
  const [abuseKey, setAbuseKey] = useState('');
  const [apiAuthToken, setApiAuthToken] = useState(() => getAuthToken());
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [workerJobs, setWorkerJobs] = useState<WorkerJobEntry[]>([]);

  // Investigation upload & per-mode active results
  const [ingestSource, setIngestSource] = useState<'upload' | 'ssh' | 'cloud'>('upload');
  const [selectedFiles, setSelectedFiles] = useState<File[]>([]);
  const [dragOver, setDragOver] = useState(false);
  const [activeCaseId, setActiveCaseId] = useState<string | null>(null);
  const [progress, setProgress] = useState<CaseProgress | null>(null);
  const [activeCase, setActiveCase] = useState<CaseDetail | null>(null);
  const [collectorSnapshot, setCollectorSnapshot] = useState<CaseDetail | null>(null);
  const [archivedCase, setArchivedCase] = useState<CaseDetail | null>(null);
  const [submitError, setSubmitError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  // Case History list
  const [cases, setCases] = useState<CaseSummary[]>([]);
  const [loadingCases, setLoadingCases] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const loadSystemStatus = async () => {
    try {
      const [st, auditRes, jobRes] = await Promise.all([
        api.getSystemStatus(),
        api.listAuditLogs(25).catch(() => ({ events: [] })),
        api.listWorkerJobs(15).catch(() => ({ jobs: [], worker_mode: 'embedded' })),
      ]);
      setSysStatus(st);
      setAuditLogs(auditRes.events);
      setWorkerJobs(jobRes.jobs);
      if (st.ollama_models.length > 0 && !st.ollama_models.some((m) => m.startsWith(llmModel))) {
        setLlmModel(st.ollama_models[0]);
      }
    } catch {
      // Backend unreachable briefly during startup
    }
  };

  const refreshCases = async () => {
    setLoadingCases(true);
    try {
      const rows = await api.listCases();
      setCases(rows);
    } finally {
      setLoadingCases(false);
    }
  };

  useEffect(() => {
    loadSystemStatus();
    refreshCases().catch(() => {});
  }, []);

  // Poll live pipeline progress when an active background case is running
  useEffect(() => {
    if (!activeCaseId) return;
    let cancelled = false;

    const poll = async () => {
      try {
        const st = await api.getCaseStatus(activeCaseId);
        if (cancelled) return;
        setProgress(st);
        if (st.status === 'COMPLETED') {
          const detail = await api.getCase(activeCaseId);
          if (!cancelled) {
            setActiveCase({ ...detail, elapsed_label: st.elapsed_seconds ? `${st.elapsed_seconds}s` : 'Completed' });
            refreshCases().catch(() => {});
          }
          return true;
        }
        if (st.status === 'FAILED') {
          setSubmitError(st.error || 'Analysis pipeline failed.');
          refreshCases().catch(() => {});
          return true;
        }
      } catch {
        // Keep polling briefly on transient hiccup
      }
      return false;
    };

    const timer = window.setInterval(async () => {
      const done = await poll();
      if (done) {
        window.clearInterval(timer);
      }
    }, 1000);
    poll();

    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [activeCaseId]);

  const handleRunAnalysis = async () => {
    if (selectedFiles.length === 0) return;
    setSubmitting(true);
    setSubmitError('');
    setActiveCase(null);
    setProgress(null);
    try {
      const res = await api.analyzeFiles(selectedFiles, llmModel, vtKey, abuseKey);
      setActiveCaseId(res.case_id);
    } catch (e) {
      setSubmitError(e instanceof Error ? e.message : String(e));
    } finally {
      setSubmitting(false);
    }
  };

  const handleRunDemo = async () => {
    setSubmitting(true);
    setSubmitError('');
    setActiveCase(null);
    setProgress(null);
    setNav('investigate');
    try {
      const res = await api.runBundledDemo(llmModel);
      setActiveCaseId(res.case_id);
    } catch (e) {
      setSubmitError(e instanceof Error ? e.message : String(e));
    } finally {
      setSubmitting(false);
    }
  };

  const handleOpenCase = async (caseId: string) => {
    setSubmitError('');
    const detail = await api.getCase(caseId);
    setArchivedCase({ ...detail, elapsed_label: 'Archived' });
  };

  const handleDeleteCase = async (caseId: string) => {
    await api.deleteCase(caseId);
    if (archivedCase?.id === caseId) setArchivedCase(null);
    if (activeCase?.id === caseId) setActiveCase(null);
    await refreshCases();
  };

  const modelChoices = Array.from(
    new Set([...(sysStatus?.ollama_models || []), 'llama3.1', 'mistral', 'llama3.1:70b']),
  );

  return (
    <div className="app-shell">
      <aside className="sidebar-rail">
        <div className="brand-lockup">
          <div className="brand-icon">
            <Shield size={19} />
          </div>
          <div>
            <p className="brand-title">SENTINEL</p>
            <div className="brand-sub">AUTONOMOUS DFIR</div>
          </div>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
          <div className="nav-section-label">Operations</div>
          <button type="button" className={`nav-item ${nav === 'investigate' ? 'active' : ''}`} onClick={() => setNav('investigate')}>
            <UploadCloud size={16} /> Investigation Desk
          </button>
          <button type="button" className={`nav-item ${nav === 'collector' ? 'active' : ''}`} onClick={() => setNav('collector')}>
            <Radio size={16} /> Live Collector
          </button>
          <button
            type="button"
            className={`nav-item ${nav === 'cases' ? 'active' : ''}`}
            onClick={() => {
              setNav('cases');
              refreshCases().catch(() => {});
            }}
          >
            <FolderKanban size={16} /> Case History ({cases.length})
          </button>
          <button type="button" className={`nav-item ${nav === 'benchmark' ? 'active' : ''}`} onClick={() => setNav('benchmark')}>
            <BarChart3 size={16} /> Benchmark &amp; Emulation
          </button>
          <button type="button" className={`nav-item ${nav === 'rules' ? 'active' : ''}`} onClick={() => setNav('rules')}>
            <BookOpen size={16} /> Rules &amp; Stack
          </button>
        </div>

        <div style={{ borderTop: '1px solid var(--border-subtle)', paddingTop: '12px' }}>
          <div className="nav-section-label">Local Inference</div>
          <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '5px' }}>
            Ollama Model
          </label>
          <select className="select mono" value={llmModel} onChange={(e) => setLlmModel(e.target.value)}>
            {modelChoices.map((m) => (
              <option key={m} value={m}>{m}</option>
            ))}
          </select>

          <div style={{ marginTop: '10px', display: 'flex', flexDirection: 'column', gap: '6px' }}>
            <div className={`status-pill ${sysStatus?.ollama_online ? 'online' : 'offline'}`}>
              <span style={{ width: 7, height: 7, borderRadius: '50%', background: 'currentColor' }} />
              {sysStatus?.ollama_online ? 'Ollama Online (:11434)' : 'Ollama Offline'}
            </div>
            <div className="status-pill online">
              <Lock size={11} />
              {sysStatus?.airgapped !== false ? 'Air-Gapped Mode (Strict)' : 'Opt-In Intel Allowed'}
            </div>
          </div>
        </div>

        <div style={{ borderTop: '1px solid var(--border-subtle)', paddingTop: '12px' }}>
          <button
            type="button"
            className="btn btn-sm"
            style={{ width: '100%', justifyContent: 'space-between' }}
            onClick={() => setShowApiKeys((v) => !v)}
          >
            <span style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
              <KeyRound size={13} /> External Intel &amp; Auth
            </span>
            <span>{showApiKeys ? '−' : '+'}</span>
          </button>
          {showApiKeys && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', marginTop: '9px' }}>
              <input
                type="password"
                className="input"
                placeholder="SENTINEL API Token (if RBAC enabled)"
                value={apiAuthToken}
                onChange={(e) => {
                  setApiAuthToken(e.target.value);
                  setAuthToken(e.target.value);
                }}
              />
              <input
                type="password"
                className="input"
                placeholder="VirusTotal API Key"
                value={vtKey}
                onChange={(e) => setVtKey(e.target.value)}
              />
              <input
                type="password"
                className="input"
                placeholder="AbuseIPDB API Key"
                value={abuseKey}
                onChange={(e) => setAbuseKey(e.target.value)}
              />
            </div>
          )}
        </div>

        <div style={{ marginTop: 'auto', fontSize: '0.72rem', color: 'var(--text-muted)', borderTop: '1px solid var(--border-subtle)', paddingTop: '10px', lineHeight: 1.5 }}>
          <div>Formats: <code>.evtx</code> <code>.pcap/ng</code> <code>.mem</code> <code>.eml</code> <code>.log</code> <code>.json</code></div>
          <div style={{ marginTop: '4px' }}>FastAPI • React • LangGraph</div>
        </div>
      </aside>

      <main className="main-workspace">
        {nav === 'investigate' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
            <div className="hero-header">
              <div>
                <h1 className="hero-h1">Autonomous Digital Forensics &amp; Incident Response</h1>
                <p className="hero-desc">
                  Upload forensic captures, connect to a remote device via SSH, or pull AWS, Azure, GCP &amp; Oracle Cloud logs via SSO. Deterministic YARA/Sigma scanners, recursive Base64/UTF-16LE decoding, and local ChromaDB MITRE ATT&amp;CK grounding execute prior to LangGraph multi-agent correlation.
                </p>
              </div>
              <div style={{ display: 'flex', gap: '8px', flexShrink: 0, flexWrap: 'wrap' }}>
                <button type="button" className="btn btn-primary" disabled={submitting} onClick={handleRunDemo}>
                  <Sparkles size={15} /> Run Bundled Demo Attack
                </button>
              </div>
            </div>

            <div className="panel-card">
              <div className="tabs-bar" style={{ marginBottom: '16px' }}>
                <button
                  type="button"
                  className={`tab-btn ${ingestSource === 'upload' ? 'active' : ''}`}
                  onClick={() => setIngestSource('upload')}
                >
                  <UploadCloud size={14} /> Upload Artifacts
                </button>
                <button
                  type="button"
                  className={`tab-btn ${ingestSource === 'ssh' ? 'active' : ''}`}
                  onClick={() => setIngestSource('ssh')}
                >
                  <Terminal size={14} /> Remote Device (SSH / WinRM)
                </button>
                <button
                  type="button"
                  className={`tab-btn ${ingestSource === 'cloud' ? 'active' : ''}`}
                  onClick={() => setIngestSource('cloud')}
                >
                  <Cloud size={14} /> Cloud Providers (AWS / Azure / GCP / OCI)
                </button>
              </div>

              {ingestSource === 'upload' && (
                <>
                  <input
                    ref={fileInputRef}
                    type="file"
                    multiple
                    accept=".evtx,.pcap,.pcapng,.cap,.raw,.mem,.vmem,.eml,.log,.audit,.json,.jsonl"
                    style={{ display: 'none' }}
                    onChange={(e) => {
                      const files = Array.from(e.target.files || []);
                      if (files.length) setSelectedFiles(files);
                    }}
                  />
                  <div
                    className={`dropzone ${dragOver ? 'drag-over' : ''}`}
                    onClick={() => fileInputRef.current?.click()}
                    onDragOver={(e) => {
                      e.preventDefault();
                      setDragOver(true);
                    }}
                    onDragLeave={() => setDragOver(false)}
                    onDrop={(e) => {
                      e.preventDefault();
                      setDragOver(false);
                      const files = Array.from(e.dataTransfer.files || []);
                      if (files.length) setSelectedFiles(files);
                    }}
                  >
                    <UploadCloud size={28} color="#38bdf8" style={{ marginBottom: '8px' }} />
                    <div style={{ fontWeight: 700, fontSize: '0.95rem' }}>
                      Drop forensic artifacts here or click to browse
                    </div>
                    <div style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', marginTop: '4px' }}>
                      Supports EVTX, PCAP/PCAPNG, Volatility Memory Images, EML Phishing, Linux Auditd/Syslog, AWS CloudTrail &amp; Azure Logs
                    </div>
                  </div>

                  {selectedFiles.length > 0 && (
                    <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: '10px', marginTop: '14px' }}>
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
                        {selectedFiles.map((f) => (
                          <span key={f.name} className="chip">{f.name} ({Math.max(1, Math.round(f.size / 1024))} KB)</span>
                        ))}
                      </div>
                      <div style={{ display: 'flex', gap: '8px' }}>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => {
                            setSelectedFiles([]);
                            setActiveCase(null);
                            setProgress(null);
                            setActiveCaseId(null);
                          }}
                        >
                          <Trash2 size={13} /> Clear
                        </button>
                        <button type="button" className="btn btn-primary" disabled={submitting} onClick={handleRunAnalysis}>
                          <Play size={14} /> Run Investigation ({selectedFiles.length})
                        </button>
                      </div>
                    </div>
                  )}

                  {submitError && (
                    <div style={{ marginTop: '12px', padding: '10px 12px', borderRadius: '8px', background: 'rgba(244, 63, 94, 0.12)', border: '1px solid rgba(244, 63, 94, 0.35)', color: '#fda4af', fontSize: '0.84rem' }}>
                      {submitError}
                    </div>
                  )}
                </>
              )}

              {ingestSource !== 'upload' && (
                <RemoteAcquisitionPanel
                  mode={ingestSource}
                  llmModel={llmModel}
                  onCaseStarted={(cid) => {
                    setSubmitError('');
                    setActiveCase(null);
                    setProgress(null);
                    setActiveCaseId(cid);
                  }}
                  onInstantSnapshot={(snap) => {
                    setSubmitError('');
                    setActiveCaseId(null);
                    setProgress(null);
                    setActiveCase(snap);
                  }}
                />
              )}
            </div>

            {progress && (
              <div className="panel-card">
                <div className="panel-card-header">
                  <h3 className="panel-title">
                    <Activity size={16} color="#38bdf8" />
                    LangGraph Pipeline — {progress.current_stage} ({progress.progress}%)
                  </h3>
                  <span className="mono" style={{ fontSize: '0.78rem', color: 'var(--text-secondary)' }}>
                    Case {progress.case_id.slice(0, 8)} • {progress.elapsed_seconds}s
                  </span>
                </div>
                <div style={{ width: '100%', height: '7px', background: '#070b14', borderRadius: '99px', overflow: 'hidden', marginBottom: '12px' }}>
                  <div
                    style={{
                      width: `${progress.progress}%`,
                      height: '100%',
                      background: progress.status === 'FAILED' ? '#f43f5e' : 'linear-gradient(90deg, #10b981, #38bdf8)',
                      transition: 'width 0.35s ease',
                    }}
                  />
                </div>
                <div className="dag-pipeline">
                  {DAG_NODES.map((n) => {
                    const isDone = progress.completed_nodes.includes(n.id);
                    return (
                      <div key={n.id} className={`dag-node ${isDone ? 'done' : progress.status === 'IN_PROGRESS' ? '' : ''}`}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '5px', fontWeight: 600 }}>
                          {isDone ? <CheckCircle2 size={13} color="#34d399" /> : <Clock size={12} color="#64748b" />}
                          {n.label}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {activeCase && <InvestigationResults activeCase={activeCase} />}
          </div>
        )}

        {nav === 'collector' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
            <LiveCollectorView
              llmModel={llmModel}
              onCaseStarted={(cid) => {
                setActiveCaseId(cid);
                setNav('investigate');
              }}
              onLoadSnapshot={(snap) => setCollectorSnapshot(snap)}
            />
            {collectorSnapshot && <InvestigationResults activeCase={collectorSnapshot} />}
          </div>
        )}

        {nav === 'cases' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
            <div className="hero-header">
              <div>
                <h1 className="hero-h1">SQLite Forensic Case Archive</h1>
                <p className="hero-desc">
                  Inspect archived multi-agent investigations instantaneously with zero model recomputation.
                </p>
              </div>
              <button type="button" className="btn btn-sm" onClick={() => refreshCases().catch(() => {})} disabled={loadingCases}>
                <RefreshCw size={13} /> Refresh Cases
              </button>
            </div>

            <div className="panel-card">
              <div style={{ overflowX: 'auto' }}>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Case ID</th>
                      <th>UTC Timestamp</th>
                      <th>Model</th>
                      <th>Status</th>
                      <th style={{ textAlign: 'right' }}>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {cases.map((c) => (
                      <tr key={c.id}>
                        <td className="mono" style={{ color: '#38bdf8', fontWeight: 700 }}>{c.id.slice(0, 8)}</td>
                        <td className="mono">{c.timestamp.slice(0, 19).replace('T', ' ')}Z</td>
                        <td className="mono">{c.llm_model}</td>
                        <td>
                          <span className={`status-pill ${c.status === 'COMPLETED' ? 'online' : c.status === 'FAILED' ? 'offline' : 'warn'}`}>
                            {c.status}
                          </span>
                        </td>
                        <td style={{ textAlign: 'right' }}>
                          <div style={{ display: 'inline-flex', gap: '6px' }}>
                            <button type="button" className="btn btn-sm btn-primary" onClick={() => handleOpenCase(c.id)}>
                              Open Case
                            </button>
                            <button
                              type="button"
                              className="btn btn-sm btn-danger"
                              title="Delete Case"
                              onClick={() => handleDeleteCase(c.id)}
                            >
                              <Trash2 size={12} />
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                    {cases.length === 0 && (
                      <tr>
                        <td colSpan={5} style={{ color: 'var(--text-muted)' }}>No investigations recorded yet.</td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            {archivedCase && <InvestigationResults activeCase={archivedCase} />}
          </div>
        )}

        {nav === 'benchmark' && <BenchmarkEmulationView />}

        {nav === 'rules' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
            <div className="hero-header">
              <div>
                <h1 className="hero-h1">Detection Rules, Air-Gap &amp; Engine Stack</h1>
                <p className="hero-desc">
                  Deterministic Sigma and YARA guardrails executed upstream of LLM synthesis alongside local Ollama and ChromaDB state.
                </p>
              </div>
              <button type="button" className="btn btn-sm" onClick={loadSystemStatus}>
                <RefreshCw size={13} /> Refresh Status
              </button>
            </div>

            <div className="kpi-grid" style={{ gridTemplateColumns: 'repeat(4, minmax(0, 1fr))' }}>
              <div className="kpi-card">
                <div className="kpi-label">Sigma YAML Rules</div>
                <div className="kpi-value" style={{ color: '#22d3ee' }}>{sysStatus?.sigma_rules.length ?? '—'}</div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">YARA Signatures</div>
                <div className="kpi-value" style={{ color: '#fb7185' }}>{sysStatus?.yara_total_rules ?? '—'}</div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">Ollama Models</div>
                <div className="kpi-value" style={{ color: '#34d399' }}>{sysStatus?.ollama_models.length ?? 0}</div>
              </div>
              <div className="kpi-card">
                <div className="kpi-label">Air-Gapped Guard</div>
                <div className="kpi-value" style={{ color: '#fbbf24' }}>{sysStatus?.airgapped !== false ? 'ON' : 'OFF'}</div>
              </div>
            </div>

            <div className="panel-card">
              <div className="panel-card-header">
                <h3 className="panel-title"><ShieldCheck size={16} color="#10b981" /> Active Sigma Detection Rules</h3>
              </div>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Rule Title</th>
                    <th>Product</th>
                    <th>Severity</th>
                    <th>ATT&amp;CK Tags</th>
                    <th>File</th>
                  </tr>
                </thead>
                <tbody>
                  {(sysStatus?.sigma_rules || []).map((r) => (
                    <tr key={r.file}>
                      <td style={{ fontWeight: 600 }}>{r.title}</td>
                      <td className="mono">{r.product}</td>
                      <td><span className="chip chip-ioc">{r.level}</span></td>
                      <td>
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '4px' }}>
                          {r.tags.map((t) => <span key={t} className="chip chip-ttp">{t}</span>)}
                        </div>
                      </td>
                      <td className="mono">{r.file}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="panel-card">
              <div className="panel-card-header">
                <h3 className="panel-title">Active YARA Signature Files</h3>
              </div>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>File</th>
                    <th>Rule Count</th>
                    <th>Signature Identifiers</th>
                  </tr>
                </thead>
                <tbody>
                  {(sysStatus?.yara_files || []).map((yf) => (
                    <tr key={yf.file}>
                      <td className="mono" style={{ fontWeight: 700 }}>{yf.file}</td>
                      <td className="mono">{yf.count}</td>
                      <td>
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '5px' }}>
                          {yf.rules.map((rn) => <span key={rn} className="chip">{rn}</span>)}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="panel-card">
              <div className="panel-card-header" style={{ flexWrap: 'wrap' }}>
                <h3 className="panel-title">Immutable Analyst Audit Trail &amp; Worker Queue</h3>
                <div style={{ display: 'flex', gap: '6px' }}>
                  <span className={`status-pill ${sysStatus?.auth_enabled ? 'online' : 'warn'}`}>
                    RBAC Auth: {sysStatus?.auth_enabled ? 'ENFORCED' : 'LOCAL OPEN'}
                  </span>
                  <span className="status-pill online">
                    Worker Mode: {sysStatus?.worker_mode || 'embedded'} ({workerJobs.length} jobs)
                  </span>
                </div>
              </div>
              <div style={{ overflowX: 'auto', maxHeight: '260px' }}>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>UTC Timestamp</th>
                      <th>Actor</th>
                      <th>Action</th>
                      <th>Target</th>
                      <th>Status</th>
                      <th>Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {auditLogs.map((ev) => (
                      <tr key={ev.id}>
                        <td className="mono">{ev.timestamp}</td>
                        <td className="mono">{ev.actor}</td>
                        <td><span className="chip">{ev.action}</span></td>
                        <td className="mono">{ev.target}</td>
                        <td>{ev.status}</td>
                        <td>{ev.details || '—'}</td>
                      </tr>
                    ))}
                    {auditLogs.length === 0 && (
                      <tr>
                        <td colSpan={6} style={{ color: 'var(--text-muted)' }}>No audit events recorded yet.</td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
