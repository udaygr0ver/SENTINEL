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
  Search,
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
import type {
  AllowlistEntry,
  AuditLogEntry,
  CaseDetail,
  CaseDiffReport,
  CaseProgress,
  CaseSummary,
  CasesAnalyticsResponse,
  CustomRuleItem,
  CustomRuleTestResult,
  IocSearchResponse,
  KBSearchMatch,
  KBStats,
  OfflineFeedSummary,
  SystemStatus,
  WorkerJobEntry,
} from './types';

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
  const [llmModel, setLlmModel] = useState('qwen3.5:9b');
  const userPickedModelRef = useRef(false);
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
  const [fastMode, setFastMode] = useState(false);

  // Case History list, filtering & snapshot diffing
  const [cases, setCases] = useState<CaseSummary[]>([]);
  const [loadingCases, setLoadingCases] = useState(false);
  const [caseSearch, setCaseSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [diffBaseId, setDiffBaseId] = useState('');
  const [diffTargetId, setDiffTargetId] = useState('');
  const [diffReport, setDiffReport] = useState<CaseDiffReport | null>(null);
  const [diffErr, setDiffErr] = useState('');
  const [iocPivotQuery, setIocPivotQuery] = useState('');
  const [iocPivotRes, setIocPivotRes] = useState<IocSearchResponse | null>(null);
  const [iocPivotBusy, setIocPivotBusy] = useState(false);
  const [iocPivotErr, setIocPivotErr] = useState('');
  const [casesAnalytics, setCasesAnalytics] = useState<CasesAnalyticsResponse | null>(null);
  const [retentionDays, setRetentionDays] = useState(30);
  const [retentionMsg, setRetentionMsg] = useState('');

  // Rules & Stack interactive governance (Allowlist, Offline Feeds, Custom Rules Studio, MITRE KB)
  const [kbStats, setKbStats] = useState<KBStats | null>(null);
  const [kbUploading, setKbUploading] = useState(false);
  const kbInputRef = useRef<HTMLInputElement | null>(null);
  const govInputRef = useRef<HTMLInputElement | null>(null);
  const [kbSearchQ, setKbSearchQ] = useState('');
  const [kbSearchCat, setKbSearchCat] = useState('');
  const [kbSearchHits, setKbSearchHits] = useState<KBSearchMatch[]>([]);
  const [kbSearchBusy, setKbSearchBusy] = useState(false);
  const [allowlist, setAllowlist] = useState<AllowlistEntry[]>([]);
  const [allowPattern, setAllowPattern] = useState('');
  const [allowKind, setAllowKind] = useState('auto');
  const [allowNote, setAllowNote] = useState('');
  const [offlineFeeds, setOfflineFeeds] = useState<OfflineFeedSummary[]>([]);
  const [feedName, setFeedName] = useState('Feodo-C2');
  const [feedContent, setFeedContent] = useState('');
  const [customRules, setCustomRules] = useState<CustomRuleItem[]>([]);
  const [ruleType, setRuleType] = useState<'sigma' | 'yara'>('sigma');
  const [ruleFilename, setRuleFilename] = useState('custom_hunt.yml');
  const [ruleContent, setRuleContent] = useState(
    'title: Custom Suspicious Command\nstatus: experimental\ndescription: Detects test trigger\nlogsource:\n    product: windows\ndetection:\n    selection:\n        Details|contains: "mimikatz"\n    condition: selection\nlevel: high\ntags:\n    - attack.t1003',
  );
  const [ruleSampleText, setRuleSampleText] = useState('Process: powershell.exe | Cmdline: invoke-mimikatz');
  const [ruleTestResult, setRuleTestResult] = useState<CustomRuleTestResult | null>(null);
  const [govMsg, setGovMsg] = useState('');
  const [govErr, setGovErr] = useState('');
  const [cmdOpen, setCmdOpen] = useState(false);
  const [cmdQuery, setCmdQuery] = useState('');
  const [cmdIdx, setCmdIdx] = useState(0);

  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const loadSystemStatus = async () => {
    try {
      const [st, auditRes, jobRes, allowRes, feedsRes, crRes] = await Promise.all([
        api.getSystemStatus(),
        api.listAuditLogs(25).catch(() => ({ events: [] })),
        api.listWorkerJobs(15).catch(() => ({ jobs: [], worker_mode: 'embedded' })),
        api.listAllowlist().catch(() => ({ entries: [] })),
        api.listOfflineFeeds().catch(() => ({ feeds: [] })),
        api.listCustomRules().catch(() => ({ rules: [] })),
      ]);
      setSysStatus(st);
      setAuditLogs(auditRes.events);
      setWorkerJobs(jobRes.jobs);
      setAllowlist(allowRes.entries);
      setOfflineFeeds(feedsRes.feeds);
      setCustomRules(crRes.rules);
      if (st.kb_stats) setKbStats(st.kb_stats);
      const preferred = st.default_model || 'qwen3.5:9b';
      setLlmModel((prev) => {
        if (st.ollama_models.length > 0) {
          const matchedPrev = st.ollama_models.find((m) => m === prev || m.startsWith(`${prev}:`));
          const matchedDefault = st.ollama_models.find((m) => m === preferred || m.startsWith(`${preferred}:`));
          if (userPickedModelRef.current && matchedPrev) {
            return matchedPrev;
          }
          return matchedDefault || matchedPrev || st.ollama_models[0];
        }
        return userPickedModelRef.current ? prev : preferred;
      });
    } catch {
      // Backend unreachable briefly during startup
    }
  };

  const runIocPivot = async (queryText: string) => {
    const clean = queryText.trim();
    if (!clean) return;
    setIocPivotBusy(true);
    setIocPivotErr('');
    try {
      const res = await api.searchIocs(clean);
      setIocPivotRes(res);
    } catch (e) {
      setIocPivotErr(e instanceof Error ? e.message : String(e));
    } finally {
      setIocPivotBusy(false);
    }
  };

  const handlePivotIoc = (ioc: string) => {
    setNav('cases');
    setIocPivotQuery(ioc);
    refreshCases().catch(() => {});
    runIocPivot(ioc).catch(() => {});
  };

  const refreshCases = async () => {
    setLoadingCases(true);
    try {
      const [rows, analytics] = await Promise.all([
        api.listCases(),
        api.getCasesAnalytics().catch(() => null),
      ]);
      setCases(rows);
      if (analytics) setCasesAnalytics(analytics);
      if (rows.length >= 2) {
        setDiffBaseId((prev) => prev || rows[1].id);
        setDiffTargetId((prev) => prev || rows[0].id);
      }
    } finally {
      setLoadingCases(false);
    }
  };

  useEffect(() => {
    loadSystemStatus();
    refreshCases().catch(() => {});
  }, []);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCmdOpen((v) => !v);
        setCmdQuery('');
        setCmdIdx(0);
      } else if (e.key === 'Escape') {
        setCmdOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  // Stream live pipeline progress via SSE with automatic polling fallback
  useEffect(() => {
    if (!activeCaseId) return;
    let cancelled = false;
    const ctrl = new AbortController();
    let fallbackTimer: number | undefined;

    const handleSnapshot = async (st: CaseProgress): Promise<boolean> => {
      if (cancelled) return true;
      setProgress(st);
      if (st.status === 'COMPLETED') {
        const detail = await api.getCase(activeCaseId);
        if (!cancelled) {
          setActiveCase({ ...detail, elapsed_label: st.elapsed_seconds ? `${st.elapsed_seconds}s` : 'Completed' });
          refreshCases().catch(() => {});
        }
        return true;
      }
      if (st.status === 'FAILED' || st.status === 'INTERRUPTED') {
        setSubmitError(st.error || `Analysis ended with status ${st.status}.`);
        refreshCases().catch(() => {});
        return true;
      }
      return false;
    };

    const startPollingFallback = () => {
      if (cancelled || fallbackTimer !== undefined) return;
      const poll = async () => {
        try {
          const st = await api.getCaseStatus(activeCaseId);
          const finished = await handleSnapshot(st);
          if (finished && fallbackTimer !== undefined) {
            window.clearInterval(fallbackTimer);
          }
        } catch {
          // retry briefly
        }
      };
      fallbackTimer = window.setInterval(poll, 1000);
      poll();
    };

    api.streamCaseProgress(
      activeCaseId,
      (st) => {
        handleSnapshot(st).catch(() => {});
      },
      async () => {
        if (cancelled) return;
        try {
          const st = await api.getCaseStatus(activeCaseId);
          const done = await handleSnapshot(st);
          if (!done) startPollingFallback();
        } catch {
          startPollingFallback();
        }
      },
      ctrl.signal,
    );

    return () => {
      cancelled = true;
      ctrl.abort();
      if (fallbackTimer !== undefined) window.clearInterval(fallbackTimer);
    };
  }, [activeCaseId]);

  const handleRunAnalysis = async () => {
    if (selectedFiles.length === 0) return;
    setSubmitting(true);
    setSubmitError('');
    setActiveCase(null);
    setProgress(null);
    try {
      const res = await api.analyzeFiles(selectedFiles, llmModel, vtKey, abuseKey, fastMode);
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
      const res = await api.runBundledDemo(llmModel, fastMode);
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

  const installedModels = sysStatus?.ollama_models || [];
  const defaultModel = sysStatus?.default_model || 'qwen3.5:9b';
  const modelChoices = Array.from(
    new Set(
      installedModels.length > 0
        ? [defaultModel, ...installedModels, llmModel]
        : [defaultModel, llmModel, 'mistral', 'llama3.1'],
    ),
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
          <button
            type="button"
            className="btn btn-sm"
            aria-label="Open Quick Command Palette"
            style={{ justifyContent: 'space-between', marginBottom: '6px' }}
            onClick={() => {
              setCmdOpen(true);
              setCmdQuery('');
              setCmdIdx(0);
            }}
          >
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
              <Search size={13} /> Quick Jump
            </span>
            <kbd className="mono" style={{ fontSize: '0.68rem', color: 'var(--text-muted)' }}>⌘K / Ctrl+K</kbd>
          </button>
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
          <select
            className="select mono"
            value={llmModel}
            onChange={(e) => {
              userPickedModelRef.current = true;
              setLlmModel(e.target.value);
            }}
          >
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
          <div>Formats: <code>.evtx</code> <code>.pcap/ng</code> <code>.mem</code> <code>.eml</code> <code>.log</code> <code>.json</code> <code>.csv</code> <code>.zip</code> <code>.exe/.elf</code></div>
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
              <div style={{ display: 'flex', gap: '12px', flexShrink: 0, flexWrap: 'wrap', alignItems: 'center' }}>
                <label style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', fontSize: '0.78rem', color: 'var(--text-secondary)', cursor: 'pointer' }}>
                  <input type="checkbox" checked={fastMode} onChange={(e) => setFastMode(e.target.checked)} />
                  Fast Deterministic Triage (0-LLM)
                </label>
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
                    accept=".evtx,.pcap,.pcapng,.cap,.raw,.mem,.vmem,.eml,.log,.audit,.json,.jsonl,.csv,.zip,.exe,.dll,.sys,.elf,.so,.bin,.dylib,.zsh_history,.bash_history,.history,.sqlite,.db"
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
                      Supports EVTX/Sysmon, PCAP/PCAPNG, Volatility Memory, EML, Auditd/Syslog, Cloud/K8s/Zeek/IdP JSON, CSV &amp; ZIP Bundles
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

            {activeCase && (
              <InvestigationResults
                activeCase={activeCase}
                selectedLlmModel={llmModel}
                onPivotIoc={handlePivotIoc}
                vtKey={vtKey}
                abuseKey={abuseKey}
                onResumed={(cid) => {
                  setActiveCaseId(cid);
                  setActiveCase(null);
                  setNav('investigate');
                }}
                onPromoteToSigma={(draft) => {
                  setRuleType('sigma');
                  setRuleFilename(draft.filename);
                  setRuleContent(draft.content);
                  setRuleSampleText(draft.sampleText);
                  setRuleTestResult(null);
                  setGovMsg(`Drafted Sigma rule ${draft.filename} from finding — dry-run or save below.`);
                  setNav('rules');
                }}
                onReanalyzed={(cid) => {
                  setActiveCaseId(cid);
                  setActiveCase(null);
                  setNav('investigate');
                }}
              />
            )}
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
            {collectorSnapshot && (
              <InvestigationResults
                activeCase={collectorSnapshot}
                selectedLlmModel={llmModel}
                onPivotIoc={handlePivotIoc}
                onPromoteToSigma={(draft) => {
                  setRuleType('sigma');
                  setRuleFilename(draft.filename);
                  setRuleContent(draft.content);
                  setRuleSampleText(draft.sampleText);
                  setRuleTestResult(null);
                  setGovMsg(`Drafted Sigma rule ${draft.filename} from finding — dry-run or save below.`);
                  setNav('rules');
                }}
              />
            )}
          </div>
        )}

        {nav === 'cases' && (() => {
          const filteredCases = cases.filter((c) => {
            if (severityFilter !== 'ALL' && (c.severity || 'LOW') !== severityFilter) return false;
            const q = caseSearch.trim().toLowerCase();
            if (!q) return true;
            return (
              c.id.toLowerCase().includes(q) ||
              c.timestamp.toLowerCase().includes(q) ||
              c.llm_model.toLowerCase().includes(q) ||
              c.status.toLowerCase().includes(q)
            );
          });
          return (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
            <div className="hero-header">
              <div>
                <h1 className="hero-h1">SQLite Forensic Case Archive</h1>
                <p className="hero-desc">
                  Inspect, triage, search, and diff archived multi-agent investigations with zero model recomputation.
                </p>
              </div>
              <div style={{ display: 'flex', gap: '8px', alignItems: 'center', flexWrap: 'wrap' }}>
                <input
                  type="number"
                  min={1}
                  max={3650}
                  className="input mono"
                  style={{ width: '78px' }}
                  aria-label="Retention days"
                  value={retentionDays}
                  onChange={(e) => setRetentionDays(Math.max(1, Number(e.target.value)))}
                />
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={async () => {
                    const preview = await api.applyRetention(retentionDays, true);
                    if (preview.candidate_ids.length === 0) {
                      setRetentionMsg(`Retention (${retentionDays}d): 0 aged case(s) older than ${preview.cutoff_iso}.`);
                      return;
                    }
                    if (window.confirm(`Prune ${preview.candidate_ids.length} case(s) older than ${retentionDays} days (${preview.cutoff_iso})?`)) {
                      const pruned = await api.applyRetention(retentionDays, false);
                      setRetentionMsg(`Pruned ${pruned.deleted_count} aged case(s).`);
                      refreshCases().catch(() => {});
                    }
                  }}
                >
                  Prune &gt;Nd
                </button>
                <button type="button" className="btn btn-sm" onClick={() => refreshCases().catch(() => {})} disabled={loadingCases}>
                  <RefreshCw size={13} /> Refresh Cases
                </button>
              </div>
            </div>
            {retentionMsg && (
              <div style={{ padding: '8px 12px', borderRadius: '8px', background: 'rgba(16, 185, 129, 0.1)', border: '1px solid rgba(16, 185, 129, 0.35)', color: '#6ee7b7', fontSize: '0.82rem' }}>
                {retentionMsg}
              </div>
            )}

            <div className="panel-card" style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
              <div className="panel-card-header" style={{ flexWrap: 'wrap' }}>
                <h3 className="panel-title">MITRE ATT&amp;CK Knowledge Base (Local ChromaDB RAG)</h3>
                <div style={{ display: 'flex', gap: '8px', alignItems: 'center', flexWrap: 'wrap' }}>
                  <span className={`status-pill ${kbStats?.available ? 'online' : 'warn'}`}>
                    {kbStats?.total_documents ?? 0} STIX Docs Indexed
                  </span>
                  <input
                    ref={kbInputRef}
                    type="file"
                    accept=".json"
                    style={{ display: 'none' }}
                    onChange={async (e) => {
                      const f = e.target.files?.[0];
                      if (!f) return;
                      setKbUploading(true);
                      setGovErr('');
                      setGovMsg('');
                      try {
                        const res = await api.ingestKbBundle(f);
                        setKbStats(res.stats);
                        setGovMsg(`Indexed ${res.indexed_count} MITRE ATT&CK STIX objects into local ChromaDB.`);
                      } catch (err) {
                        setGovErr(err instanceof Error ? err.message : String(err));
                      } finally {
                        setKbUploading(false);
                        if (kbInputRef.current) kbInputRef.current.value = '';
                      }
                    }}
                  />
                  <button
                    type="button"
                    className="btn btn-sm btn-primary"
                    disabled={kbUploading}
                    onClick={() => kbInputRef.current?.click()}
                  >
                    <UploadCloud size={13} /> {kbUploading ? 'Indexing STIX...' : 'Ingest Offline STIX (.json)'}
                  </button>
                </div>
              </div>
              <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', fontSize: '0.8rem' }}>
                <span className="chip">Techniques: {kbStats?.categories.technique ?? 0}</span>
                <span className="chip">APT Groups: {kbStats?.categories.group ?? 0}</span>
                <span className="chip">Software/Tools: {kbStats?.categories.software ?? 0}</span>
                <span className="chip">Mitigations: {kbStats?.categories.mitigation ?? 0}</span>
              </div>
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  if (!kbSearchQ.trim()) return;
                  setKbSearchBusy(true);
                  setGovErr('');
                  try {
                    const res = await api.searchKb(kbSearchQ, kbSearchCat, 5);
                    setKbSearchHits(res.matches || []);
                  } catch (err) {
                    setGovErr(err instanceof Error ? err.message : String(err));
                  } finally {
                    setKbSearchBusy(false);
                  }
                }}
                style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', marginTop: '4px' }}
              >
                <input
                  className="input mono"
                  style={{ flex: 1 }}
                  aria-label="Search MITRE ATT&CK knowledge base"
                  placeholder="Search ATT&CK Techniques, Groups, Software, Mitigations (e.g. PowerShell, APT29, vssadmin)..."
                  value={kbSearchQ}
                  onChange={(e) => setKbSearchQ(e.target.value)}
                />
                <select className="select" style={{ width: '160px' }} value={kbSearchCat} onChange={(e) => setKbSearchCat(e.target.value)}>
                  <option value="">All Categories</option>
                  <option value="technique">Techniques</option>
                  <option value="group">APT Groups</option>
                  <option value="software">Software/Tools</option>
                  <option value="mitigation">Mitigations</option>
                </select>
                <button type="submit" className="btn btn-sm btn-primary" disabled={kbSearchBusy || !kbSearchQ.trim()}>
                  <Search size={13} /> {kbSearchBusy ? 'Searching...' : 'Search KB'}
                </button>
              </form>
              {kbSearchHits.length > 0 && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                  {kbSearchHits.map((m) => (
                    <div key={`${m.category}-${m.technique_id}`} style={{ padding: '7px 9px', borderRadius: '6px', background: '#070b14', border: '1px solid var(--border-subtle)', fontSize: '0.78rem' }}>
                      <span className="chip">{m.category.toUpperCase()}</span>{' '}
                      <span className="mono" style={{ color: '#38bdf8', fontWeight: 700 }}>{m.technique_id}</span>{' '}
                      <strong>{m.name}</strong>{' '}
                      <span className="mono" style={{ color: 'var(--text-muted)', fontSize: '0.72rem' }}>(dist={m.distance.toFixed(3)})</span>
                      <div style={{ color: '#cbd5e1', marginTop: '3px' }}>{m.description}</div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="panel-card" style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
              <div style={{ display: 'flex', gap: '10px', flexWrap: 'wrap', alignItems: 'center' }}>
                <input
                  className="input"
                  style={{ flex: '1 1 240px' }}
                  placeholder="Search Case ID, UTC date, status, model..."
                  value={caseSearch}
                  onChange={(e) => setCaseSearch(e.target.value)}
                />
                <select
                  className="select"
                  style={{ width: '180px' }}
                  value={severityFilter}
                  onChange={(e) => setSeverityFilter(e.target.value)}
                >
                  <option value="ALL">All Severities</option>
                  <option value="CRITICAL">CRITICAL</option>
                  <option value="HIGH">HIGH</option>
                  <option value="MEDIUM">MEDIUM</option>
                  <option value="LOW">LOW</option>
                </select>
              </div>

              <div style={{ overflowX: 'auto' }}>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Case ID</th>
                      <th>UTC Timestamp</th>
                      <th>Model</th>
                      <th>Severity</th>
                      <th>Status</th>
                      <th style={{ textAlign: 'right' }}>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredCases.map((c) => (
                      <tr key={c.id}>
                        <td className="mono" style={{ color: '#38bdf8', fontWeight: 700 }}>{c.id.slice(0, 8)}</td>
                        <td className="mono">{c.timestamp.slice(0, 19).replace('T', ' ')}Z</td>
                        <td className="mono">{c.llm_model}</td>
                        <td>
                          <span className={`chip ${c.severity === 'CRITICAL' || c.severity === 'HIGH' ? 'chip-ioc' : ''}`}>
                            {c.severity || 'LOW'} ({c.severity_score ?? 0})
                          </span>
                        </td>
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
                    {filteredCases.length === 0 && (
                      <tr>
                        <td colSpan={6} style={{ color: 'var(--text-muted)' }}>No matching investigations found.</td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            {casesAnalytics && casesAnalytics.total_cases > 0 && (
              <div className="panel-card" style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                <div className="panel-card-header" style={{ flexWrap: 'wrap' }}>
                  <h3 className="panel-title">Cross-Case SOC Posture Analytics</h3>
                  <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
                    <span className="chip">{casesAnalytics.total_cases} Cases</span>
                    <span className="chip">{casesAnalytics.total_artifacts} Artifacts</span>
                    <span className="chip chip-ioc">{casesAnalytics.unique_iocs_count} Unique IOCs</span>
                    <span className="chip chip-ioc">CRIT {casesAnalytics.by_severity.CRITICAL || 0}</span>
                    <span className="chip">HIGH {casesAnalytics.by_severity.HIGH || 0}</span>
                    <span className="chip">MED {casesAnalytics.by_severity.MEDIUM || 0}</span>
                    <span className="chip">LOW {casesAnalytics.by_severity.LOW || 0}</span>
                  </div>
                </div>
                {casesAnalytics.top_ttps.length > 0 && (
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px', alignItems: 'center', fontSize: '0.78rem' }}>
                    <span style={{ color: 'var(--text-secondary)' }}>Top Recurring TTPs:</span>
                    {casesAnalytics.top_ttps.slice(0, 6).map((t) => (
                      <button
                        key={t.technique}
                        type="button"
                        className="chip chip-ttp"
                        style={{ cursor: 'pointer', border: 'none' }}
                        onClick={() => handlePivotIoc(t.technique)}
                        title="Pivot search this ATT&CK technique"
                      >
                        {t.technique} ({t.cases})
                      </button>
                    ))}
                  </div>
                )}
                {casesAnalytics.top_iocs.length > 0 && (
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px', alignItems: 'center', fontSize: '0.78rem' }}>
                    <span style={{ color: 'var(--text-secondary)' }}>Recurring IOCs:</span>
                    {casesAnalytics.top_iocs.slice(0, 6).map((it) => (
                      <button
                        key={it.ioc}
                        type="button"
                        className="chip chip-ioc"
                        style={{ cursor: 'pointer', border: 'none' }}
                        onClick={() => handlePivotIoc(it.ioc)}
                        title="Pivot search this IOC"
                      >
                        {it.ioc} ({it.cases})
                      </button>
                    ))}
                  </div>
                )}
              </div>
            )}

            <div className="panel-card" style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
              <div className="panel-card-header">
                <h3 className="panel-title">Cross-Case IOC &amp; Entity Pivot Search</h3>
                {iocPivotRes && (
                  <span className="status-pill online">
                    {iocPivotRes.total_cases_matched} case(s) • {iocPivotRes.total_artifact_hits} hit(s)
                  </span>
                )}
              </div>
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  runIocPivot(iocPivotQuery);
                }}
                style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}
              >
                <input
                  className="input mono"
                  style={{ flex: 1 }}
                  aria-label="Cross-case IOC pivot search"
                  placeholder="Pivot IP, SHA-256 hash, hostname, username, or ATT&CK TTP (e.g. T1059.001, 10.10.10.50)..."
                  value={iocPivotQuery}
                  onChange={(e) => setIocPivotQuery(e.target.value)}
                />
                <button type="submit" className="btn btn-primary" disabled={iocPivotBusy || !iocPivotQuery.trim()}>
                  <Search size={13} /> {iocPivotBusy ? 'Searching...' : 'Pivot Search'}
                </button>
              </form>
              {iocPivotErr && <p style={{ color: '#fda4af', fontSize: '0.82rem' }}>{iocPivotErr}</p>}
              {iocPivotRes && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                  {iocPivotRes.matches.length === 0 ? (
                    <span style={{ color: 'var(--text-muted)', fontSize: '0.82rem' }}>
                      No historical cases matched &ldquo;{iocPivotRes.query}&rdquo;.
                    </span>
                  ) : (
                    iocPivotRes.matches.map((m) => (
                      <div
                        key={m.case_id}
                        style={{
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'center',
                          gap: '10px',
                          flexWrap: 'wrap',
                          padding: '8px 10px',
                          borderRadius: '6px',
                          background: '#070b14',
                          border: '1px solid var(--border-subtle)',
                          fontSize: '0.8rem',
                        }}
                      >
                        <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', alignItems: 'center' }}>
                          <span className="mono" style={{ color: '#38bdf8', fontWeight: 700 }}>{m.case_id.slice(0, 8)}</span>
                          <span className="chip">{m.severity} ({m.severity_score})</span>
                          <span className="chip chip-ioc">{m.hit_count} artifact hit(s)</span>
                          {m.matched_iocs.slice(0, 4).map((ioc) => (
                            <span key={ioc} className="chip">{ioc}</span>
                          ))}
                        </div>
                        <button type="button" className="btn btn-sm btn-primary" onClick={() => handleOpenCase(m.case_id)}>
                          Open Case
                        </button>
                      </div>
                    ))
                  )}
                </div>
              )}
            </div>

            {cases.length >= 2 && (
              <div className="panel-card" style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                <div className="panel-card-header">
                  <h3 className="panel-title">Case &amp; Snapshot Diff Comparison</h3>
                </div>
                <div style={{ display: 'flex', gap: '10px', flexWrap: 'wrap', alignItems: 'center' }}>
                  <select className="select mono" style={{ flex: 1 }} value={diffBaseId} onChange={(e) => setDiffBaseId(e.target.value)}>
                    {cases.map((c) => (
                      <option key={`base-${c.id}`} value={c.id}>
                        Base: {c.id.slice(0, 8)} ({c.timestamp.slice(0, 19)})
                      </option>
                    ))}
                  </select>
                  <select className="select mono" style={{ flex: 1 }} value={diffTargetId} onChange={(e) => setDiffTargetId(e.target.value)}>
                    {cases.map((c) => (
                      <option key={`tgt-${c.id}`} value={c.id}>
                        Target: {c.id.slice(0, 8)} ({c.timestamp.slice(0, 19)})
                      </option>
                    ))}
                  </select>
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={async () => {
                      setDiffErr('');
                      try {
                        setDiffReport(await api.diffCases(diffBaseId, diffTargetId));
                      } catch (e) {
                        setDiffErr(e instanceof Error ? e.message : String(e));
                      }
                    }}
                  >
                    Compare Snapshots
                  </button>
                </div>
                {diffErr && <p style={{ color: '#fda4af', fontSize: '0.82rem' }}>{diffErr}</p>}
                {diffReport && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', fontSize: '0.82rem' }}>
                    <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
                      <span className="chip">Base: {diffReport.base_count} artifacts</span>
                      <span className="chip">Target: {diffReport.target_count} artifacts</span>
                      <span className="chip chip-ioc">+{diffReport.added_artifacts.length} Added</span>
                      <span className="chip">-{diffReport.removed_artifacts.length} Removed</span>
                      {diffReport.new_ttps.map((t) => <span key={t} className="chip chip-ttp">New TTP: {t}</span>)}
                    </div>
                    {diffReport.added_iocs.length > 0 && (
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
                        {diffReport.added_iocs.map((ioc) => <span key={ioc} className="chip chip-ioc">New IOC: {ioc}</span>)}
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}

            {archivedCase && (
              <InvestigationResults
                activeCase={archivedCase}
                selectedLlmModel={llmModel}
                onPivotIoc={handlePivotIoc}
                vtKey={vtKey}
                abuseKey={abuseKey}
                onResumed={(cid) => {
                  setActiveCaseId(cid);
                  setActiveCase(null);
                  setNav('investigate');
                }}
                onPromoteToSigma={(draft) => {
                  setRuleType('sigma');
                  setRuleFilename(draft.filename);
                  setRuleContent(draft.content);
                  setRuleSampleText(draft.sampleText);
                  setRuleTestResult(null);
                  setGovMsg(`Drafted Sigma rule ${draft.filename} from finding — dry-run or save below.`);
                  setNav('rules');
                }}
                onReanalyzed={(cid) => {
                  setActiveCaseId(cid);
                  setActiveCase(null);
                  setNav('investigate');
                }}
              />
            )}
          </div>
          );
        })()}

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
              <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
                <input
                  ref={govInputRef}
                  type="file"
                  accept=".json"
                  style={{ display: 'none' }}
                  onChange={async (e) => {
                    const f = e.target.files?.[0];
                    if (!f) return;
                    setGovErr('');
                    setGovMsg('');
                    try {
                      const parsed = JSON.parse(await f.text());
                      const res = await api.importGovernanceBundle(parsed);
                      setGovMsg(`Imported ${res.rules_imported} rule(s) & ${res.allowlist_imported} allowlist entry(s).`);
                      await loadSystemStatus();
                    } catch (err) {
                      setGovErr(err instanceof Error ? err.message : String(err));
                    } finally {
                      if (govInputRef.current) govInputRef.current.value = '';
                    }
                  }}
                />
                <button type="button" className="btn btn-sm" onClick={() => api.exportGovernanceBundle().catch((e) => setGovErr(String(e)))}>
                  Export Governance (.json)
                </button>
                <button type="button" className="btn btn-sm" onClick={() => govInputRef.current?.click()}>
                  Import Governance (.json)
                </button>
                <button type="button" className="btn btn-sm" onClick={loadSystemStatus}>
                  <RefreshCw size={13} /> Refresh Status
                </button>
              </div>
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

            <div className="panel-card" style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
              <div className="panel-card-header" style={{ flexWrap: 'wrap' }}>
                <h3 className="panel-title">MITRE ATT&amp;CK Knowledge Base (Local ChromaDB RAG)</h3>
                <div style={{ display: 'flex', gap: '8px', alignItems: 'center', flexWrap: 'wrap' }}>
                  <span className={`status-pill ${kbStats?.available ? 'online' : 'warn'}`}>
                    {kbStats?.total_documents ?? 0} STIX Docs Indexed
                  </span>
                  <input
                    ref={kbInputRef}
                    type="file"
                    accept=".json"
                    style={{ display: 'none' }}
                    onChange={async (e) => {
                      const f = e.target.files?.[0];
                      if (!f) return;
                      setKbUploading(true);
                      setGovErr('');
                      setGovMsg('');
                      try {
                        const res = await api.ingestKbBundle(f);
                        setKbStats(res.stats);
                        setGovMsg(`Indexed ${res.indexed_count} MITRE ATT&CK STIX objects into local ChromaDB.`);
                      } catch (err) {
                        setGovErr(err instanceof Error ? err.message : String(err));
                      } finally {
                        setKbUploading(false);
                        if (kbInputRef.current) kbInputRef.current.value = '';
                      }
                    }}
                  />
                  <button
                    type="button"
                    className="btn btn-sm btn-primary"
                    disabled={kbUploading}
                    onClick={() => kbInputRef.current?.click()}
                  >
                    <UploadCloud size={13} /> {kbUploading ? 'Indexing STIX...' : 'Ingest Offline STIX (.json)'}
                  </button>
                </div>
              </div>
              <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', fontSize: '0.8rem' }}>
                <span className="chip">Techniques: {kbStats?.categories.technique ?? 0}</span>
                <span className="chip">APT Groups: {kbStats?.categories.group ?? 0}</span>
                <span className="chip">Software/Tools: {kbStats?.categories.software ?? 0}</span>
                <span className="chip">Mitigations: {kbStats?.categories.mitigation ?? 0}</span>
              </div>
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  if (!kbSearchQ.trim()) return;
                  setKbSearchBusy(true);
                  setGovErr('');
                  try {
                    const res = await api.searchKb(kbSearchQ, kbSearchCat, 5);
                    setKbSearchHits(res.matches || []);
                  } catch (err) {
                    setGovErr(err instanceof Error ? err.message : String(err));
                  } finally {
                    setKbSearchBusy(false);
                  }
                }}
                style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', marginTop: '4px' }}
              >
                <input
                  className="input mono"
                  style={{ flex: 1 }}
                  aria-label="Search MITRE ATT&CK knowledge base"
                  placeholder="Search ATT&CK Techniques, Groups, Software, Mitigations (e.g. PowerShell, APT29, vssadmin)..."
                  value={kbSearchQ}
                  onChange={(e) => setKbSearchQ(e.target.value)}
                />
                <select className="select" style={{ width: '160px' }} value={kbSearchCat} onChange={(e) => setKbSearchCat(e.target.value)}>
                  <option value="">All Categories</option>
                  <option value="technique">Techniques</option>
                  <option value="group">APT Groups</option>
                  <option value="software">Software/Tools</option>
                  <option value="mitigation">Mitigations</option>
                </select>
                <button type="submit" className="btn btn-sm btn-primary" disabled={kbSearchBusy || !kbSearchQ.trim()}>
                  <Search size={13} /> {kbSearchBusy ? 'Searching...' : 'Search KB'}
                </button>
              </form>
              {kbSearchHits.length > 0 && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                  {kbSearchHits.map((m) => (
                    <div key={`${m.category}-${m.technique_id}`} style={{ padding: '7px 9px', borderRadius: '6px', background: '#070b14', border: '1px solid var(--border-subtle)', fontSize: '0.78rem' }}>
                      <span className="chip">{m.category.toUpperCase()}</span>{' '}
                      <span className="mono" style={{ color: '#38bdf8', fontWeight: 700 }}>{m.technique_id}</span>{' '}
                      <strong>{m.name}</strong>{' '}
                      <span className="mono" style={{ color: 'var(--text-muted)', fontSize: '0.72rem' }}>(dist={m.distance.toFixed(3)})</span>
                      <div style={{ color: '#cbd5e1', marginTop: '3px' }}>{m.description}</div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="panel-card" style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
              <div className="panel-card-header" style={{ flexWrap: 'wrap' }}>
                <h3 className="panel-title">Custom Detection Rule Studio &amp; Tester (data/custom_rules/)</h3>
                <span className="status-pill online">
                  Syslog UDP:{sysStatus?.syslog_port ?? 5140} {sysStatus?.syslog_receiver_active ? 'ON' : 'OFF'} • TCP:{sysStatus?.syslog_tcp_port ?? 5141} {sysStatus?.syslog_tcp_active ? 'ON' : 'OFF'}
                </span>
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '140px 1fr auto auto', gap: '8px', alignItems: 'center' }}>
                <select
                  className="select"
                  value={ruleType}
                  onChange={(e) => {
                    const next = e.target.value as 'sigma' | 'yara';
                    setRuleType(next);
                    setRuleFilename(next === 'sigma' ? 'custom_hunt.yml' : 'custom_sig.yar');
                    setRuleContent(
                      next === 'sigma'
                        ? 'title: Custom Suspicious Command\nstatus: experimental\ndescription: Detects test trigger\nlogsource:\n    product: windows\ndetection:\n    selection:\n        Details|contains: "mimikatz"\n    condition: selection\nlevel: high\ntags:\n    - attack.t1003'
                        : 'rule Custom_Test_Sig {\n    meta:\n        description = "Detects test payload"\n        mitre = "T1059"\n    strings:\n        $a = "mimikatz" nocase\n    condition:\n        $a\n}',
                    );
                  }}
                >
                  <option value="sigma">Sigma YAML</option>
                  <option value="yara">YARA Rule</option>
                </select>
                <input
                  className="input mono"
                  value={ruleFilename}
                  onChange={(e) => setRuleFilename(e.target.value)}
                  placeholder="custom_rule.yml"
                />
                <button
                  type="button"
                  className="btn"
                  onClick={async () => {
                    setGovErr('');
                    setGovMsg('');
                    try {
                      const res = await api.testCustomRule(ruleType, ruleContent, ruleSampleText);
                      setRuleTestResult(res);
                    } catch (e) {
                      setGovErr(e instanceof Error ? e.message : String(e));
                    }
                  }}
                >
                  Test Rule
                </button>
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={async () => {
                    setGovErr('');
                    setGovMsg('');
                    try {
                      const res = await api.saveCustomRule(ruleType, ruleFilename, ruleContent);
                      setGovMsg(`Saved custom ${ruleType.toUpperCase()} rule: ${res.filename}`);
                      await loadSystemStatus();
                    } catch (e) {
                      setGovErr(e instanceof Error ? e.message : String(e));
                    }
                  }}
                >
                  Save Rule
                </button>
              </div>
              <textarea
                className="input mono"
                rows={5}
                value={ruleContent}
                onChange={(e) => setRuleContent(e.target.value)}
              />
              <input
                className="input mono"
                value={ruleSampleText}
                onChange={(e) => setRuleSampleText(e.target.value)}
                placeholder="Sample telemetry log string to test against..."
              />
              {ruleTestResult && (
                <div style={{ fontSize: '0.8rem', color: ruleTestResult.matches_count > 0 ? '#6ee7b7' : '#fbbf24' }}>
                  Dry-run result: {ruleTestResult.matches_count} match(es)
                  {ruleTestResult.matches[0]?.details ? ` — ${ruleTestResult.matches[0].details}` : ''}
                </div>
              )}
              {customRules.length > 0 && (
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px' }}>
                  {customRules.map((cr) => (
                    <span key={`${cr.rule_type}-${cr.filename}`} className="chip">
                      {cr.rule_type.toUpperCase()}: {cr.filename}
                      <button
                        type="button"
                        style={{ marginLeft: '6px', background: 'none', border: 'none', color: '#fda4af', cursor: 'pointer' }}
                        onClick={async () => {
                          await api.deleteCustomRule(cr.rule_type, cr.filename);
                          await loadSystemStatus();
                        }}
                      >
                        ×
                      </button>
                    </span>
                  ))}
                </div>
              )}
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(380px, 1fr))', gap: '14px' }}>
              <div className="panel-card" style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                <div className="panel-card-header">
                  <h3 className="panel-title">Organization Allowlist ({allowlist.length})</h3>
                </div>
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 120px auto', gap: '6px' }}>
                  <input
                    className="input mono"
                    placeholder="10.0.0.0/8, corp.internal, splunkd"
                    value={allowPattern}
                    onChange={(e) => setAllowPattern(e.target.value)}
                  />
                  <select className="select" value={allowKind} onChange={(e) => setAllowKind(e.target.value)}>
                    <option value="auto">Auto</option>
                    <option value="ip">IP</option>
                    <option value="cidr">CIDR</option>
                    <option value="domain">Domain</option>
                    <option value="process">Process</option>
                    <option value="substring">Substring</option>
                  </select>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={async () => {
                      setGovErr('');
                      setGovMsg('');
                      try {
                        await api.addAllowlistEntry(allowPattern, allowKind, allowNote);
                        setAllowPattern('');
                        setAllowNote('');
                        setGovMsg('Added allowlist entry.');
                        await loadSystemStatus();
                      } catch (e) {
                        setGovErr(e instanceof Error ? e.message : String(e));
                      }
                    }}
                  >
                    Add
                  </button>
                </div>
                <input
                  className="input"
                  placeholder="Optional reason/note (e.g. Internal DNS resolver)"
                  value={allowNote}
                  onChange={(e) => setAllowNote(e.target.value)}
                />
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
                  {allowlist.map((entry) => (
                    <span key={entry.id} className="chip">
                      [{entry.kind}] {entry.pattern}
                      <button
                        type="button"
                        style={{ marginLeft: '6px', background: 'none', border: 'none', color: '#fda4af', cursor: 'pointer' }}
                        onClick={async () => {
                          await api.deleteAllowlistEntry(entry.id);
                          await loadSystemStatus();
                        }}
                      >
                        ×
                      </button>
                    </span>
                  ))}
                  {allowlist.length === 0 && <span style={{ color: 'var(--text-muted)', fontSize: '0.8rem' }}>No allowlist rules defined.</span>}
                </div>
              </div>

              <div className="panel-card" style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                <div className="panel-card-header">
                  <h3 className="panel-title">Air-Gapped Offline Threat Feeds ({offlineFeeds.length})</h3>
                </div>
                <div style={{ display: 'flex', gap: '6px' }}>
                  <input className="input mono" value={feedName} onChange={(e) => setFeedName(e.target.value)} placeholder="Feed Name" />
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={!feedContent.trim()}
                    onClick={async () => {
                      setGovErr('');
                      setGovMsg('');
                      try {
                        const r = await api.importOfflineFeed(feedName, feedContent, 'auto');
                        setFeedContent('');
                        setGovMsg(`Imported ${r.imported} indicator(s) into ${r.feed_name}.`);
                        await loadSystemStatus();
                      } catch (e) {
                        setGovErr(e instanceof Error ? e.message : String(e));
                      }
                    }}
                  >
                    Import Feed
                  </button>
                </div>
                <textarea
                  className="input mono"
                  rows={3}
                  placeholder="Paste IPs, domains, hashes (lines), CSV (indicator,threat,conf), or STIX 2.1 JSON..."
                  value={feedContent}
                  onChange={(e) => setFeedContent(e.target.value)}
                />
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
                  {offlineFeeds.map((f) => (
                    <span key={f.feed_name} className="chip chip-ioc">
                      {f.feed_name} ({f.indicator_count} IOCs)
                      <button
                        type="button"
                        style={{ marginLeft: '6px', background: 'none', border: 'none', color: '#fecaca', cursor: 'pointer' }}
                        onClick={async () => {
                          await api.deleteOfflineFeed(f.feed_name);
                          await loadSystemStatus();
                        }}
                      >
                        ×
                      </button>
                    </span>
                  ))}
                  {offlineFeeds.length === 0 && <span style={{ color: 'var(--text-muted)', fontSize: '0.8rem' }}>No offline threat feeds imported yet.</span>}
                </div>
              </div>
            </div>

            {govMsg && <div style={{ padding: '8px 10px', borderRadius: '6px', background: 'rgba(16, 185, 129, 0.1)', color: '#6ee7b7', fontSize: '0.82rem' }}>{govMsg}</div>}
            {govErr && <div style={{ padding: '8px 10px', borderRadius: '6px', background: 'rgba(244, 63, 94, 0.12)', color: '#fda4af', fontSize: '0.82rem' }}>{govErr}</div>}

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

      {cmdOpen && (() => {
        const items: { label: string; group: string; run: () => void }[] = [
          { label: 'Go to Investigation Desk', group: 'View', run: () => setNav('investigate') },
          { label: 'Go to Live Collector', group: 'View', run: () => setNav('collector') },
          { label: 'Go to Case History', group: 'View', run: () => { setNav('cases'); refreshCases().catch(() => {}); } },
          { label: 'Go to Benchmark & Emulation', group: 'View', run: () => setNav('benchmark') },
          { label: 'Go to Rules & Stack', group: 'View', run: () => { setNav('rules'); loadSystemStatus(); } },
          { label: 'Action: Run Fast Demo Triage', group: 'Action', run: () => { setFastMode(true); api.runBundledDemo(llmModel, true).then((r) => { setActiveCaseId(r.case_id); setNav('investigate'); }).catch(() => {}); } },
          ...cases.slice(0, 12).map((c) => ({
            label: `Open Case ${c.id.slice(0, 8)} (${c.severity || 'LOW'} • ${c.status})`,
            group: 'Case',
            run: () => {
              setNav('cases');
              handleOpenCase(c.id).catch(() => {});
            },
          })),
        ];
        const q = cmdQuery.trim().toLowerCase();
        const visible = items.filter((it) => !q || it.label.toLowerCase().includes(q) || it.group.toLowerCase().includes(q));
        const activeIdx = Math.min(cmdIdx, Math.max(0, visible.length - 1));
        return (
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Quick Command Palette"
            style={{ position: 'fixed', inset: 0, background: 'rgba(2, 6, 23, 0.72)', zIndex: 9999, display: 'flex', justifyContent: 'center', alignItems: 'flex-start', paddingTop: '12vh' }}
            onClick={() => setCmdOpen(false)}
          >
            <div
              className="panel-card"
              style={{ width: 'min(580px, 92vw)', padding: '14px', boxShadow: '0 24px 64px rgba(0,0,0,0.65)' }}
              onClick={(e) => e.stopPropagation()}
            >
              <input
                autoFocus
                aria-label="Filter commands and cases"
                className="input"
                placeholder="Jump to view, trigger action, or open case ID..."
                value={cmdQuery}
                onChange={(e) => { setCmdQuery(e.target.value); setCmdIdx(0); }}
                onKeyDown={(e) => {
                  if (e.key === 'ArrowDown') {
                    e.preventDefault();
                    setCmdIdx((i) => Math.min(visible.length - 1, i + 1));
                  } else if (e.key === 'ArrowUp') {
                    e.preventDefault();
                    setCmdIdx((i) => Math.max(0, i - 1));
                  } else if (e.key === 'Enter' && visible[activeIdx]) {
                    e.preventDefault();
                    visible[activeIdx].run();
                    setCmdOpen(false);
                  }
                }}
              />
              <div style={{ marginTop: '10px', maxHeight: '300px', overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: '4px' }}>
                {visible.map((it, i) => (
                  <button
                    key={`${it.group}-${it.label}`}
                    type="button"
                    className="btn btn-sm"
                    style={{
                      justifyContent: 'space-between',
                      width: '100%',
                      background: i === activeIdx ? 'rgba(56, 189, 248, 0.18)' : 'transparent',
                      border: i === activeIdx ? '1px solid rgba(56, 189, 248, 0.45)' : '1px solid transparent',
                    }}
                    onClick={() => { it.run(); setCmdOpen(false); }}
                  >
                    <span>{it.label}</span>
                    <span className="chip" style={{ fontSize: '0.68rem' }}>{it.group}</span>
                  </button>
                ))}
                {visible.length === 0 && (
                  <div style={{ padding: '12px', color: 'var(--text-muted)', fontSize: '0.82rem' }}>No matching views or cases.</div>
                )}
              </div>
            </div>
          </div>
        );
      })()}
    </div>
  );
}
