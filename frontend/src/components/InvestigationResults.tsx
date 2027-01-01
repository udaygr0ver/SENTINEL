import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  Bot,
  Crosshair,
  Download,
  FileText,
  Globe,
  Grid,
  MessageSquare,
  Network,
  Search,
  Send,
  ShieldAlert,
  Ticket,
} from 'lucide-react';
import { api, artifactsToCsv, artifactsToJsonl, downloadTextFile, extractTtps } from '../api';
import type { CaseAskResponse, CaseDetail } from '../types';
import { AttackGraphView } from './AttackGraphView';
import { AttckMatrixView } from './AttckMatrixView';
import { CodeBlock, MarkdownView } from './MarkdownView';
import { TimelineChartView } from './TimelineChartView';

type TabKey =
  | 'timeline'
  | 'graph'
  | 'attck'
  | 'agents'
  | 'iocs'
  | 'intel'
  | 'remediation'
  | 'hunting'
  | 'ticket'
  | 'report'
  | 'copilot';

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function buildPrintableHtmlReport(
  activeCase: CaseDetail,
  uniqueIocs: string[],
  ttps: string[],
  reportText: string,
): string {
  const esc = escapeHtml;
  const rows = (activeCase.artifacts || [])
    .slice(0, 200)
    .map(
      (a) =>
        `<tr><td>${esc(a.timestamp)}</td><td>${esc(a.source_type)}</td><td>${esc(a.host || '—')}</td><td>${esc(a.user || '—')}</td><td>${esc(a.ioc_detected || '—')}</td><td>${esc(a.details)}</td></tr>`,
    )
    .join('\n');
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>SENTINEL DFIR Report — ${esc(activeCase.id.slice(0, 8))}</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 32px; color: #0f172a; line-height: 1.5; }
  h1, h2 { border-bottom: 2px solid #cbd5e1; padding-bottom: 4px; }
  .meta { display: flex; gap: 24px; flex-wrap: wrap; background: #f8fafc; border: 1px solid #cbd5e1; padding: 12px 16px; border-radius: 6px; margin-bottom: 18px; }
  pre { white-space: pre-wrap; background: #f8fafc; border: 1px solid #e2e8f0; padding: 12px; border-radius: 6px; font-size: 13px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 10px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; vertical-align: top; }
  th { background: #e2e8f0; }
  @media print {
    body { margin: 12px; color: #000; }
    h1, h2 { page-break-after: avoid; }
    tr, .meta, pre { page-break-inside: avoid; }
  }
</style>
</head>
<body>
  <h1>SENTINEL Incident Response Report</h1>
  <div class="meta">
    <div><strong>Case ID:</strong> ${esc(activeCase.id)}</div>
    <div><strong>Timestamp:</strong> ${esc(activeCase.timestamp)}</div>
    <div><strong>Model:</strong> ${esc(activeCase.llm_model)}</div>
    <div><strong>Artifacts:</strong> ${(activeCase.artifacts || []).length}</div>
    <div><strong>Unique IOCs:</strong> ${uniqueIocs.length}</div>
    <div><strong>MITRE ATT&amp;CK TTPs:</strong> ${esc(ttps.join(', ') || 'None')}</div>
  </div>
  <h2>Executive Report</h2>
  <pre>${esc(reportText)}</pre>
  <h2>Chronological Attack Narrative</h2>
  <pre>${esc(activeCase.timeline || 'N/A')}</pre>
  <h2>SOC Remediation Playbook</h2>
  <pre>${esc(activeCase.remediation_plan || 'N/A')}</pre>
  <h2>Normalized Forensic Evidence (Top 200)</h2>
  <table><thead><tr><th>UTC Timestamp</th><th>Source</th><th>Host</th><th>User</th><th>IOC</th><th>Details</th></tr></thead><tbody>${rows}</tbody></table>
  ${(activeCase.copilot_history || []).length > 0 ? `<h2>Ask SENTINEL Copilot Transcript</h2>${(activeCase.copilot_history || []).map((t) => `<p><strong>Q:</strong> ${esc(t.question)}</p><pre>${esc(t.answer)}</pre>`).join('')}` : ''}
</body>
</html>`;
}

export const InvestigationResults: React.FC<{
  activeCase: CaseDetail;
  selectedLlmModel?: string;
  onPivotIoc?: (ioc: string) => void;
  onReanalyzed?: (newCaseId: string) => void;
  onResumed?: (caseId: string) => void;
  onPromoteToSigma?: (draft: { filename: string; content: string; sampleText: string }) => void;
  vtKey?: string;
  abuseKey?: string;
}> = ({ activeCase, selectedLlmModel, onPivotIoc, onReanalyzed, onResumed, onPromoteToSigma, vtKey = '', abuseKey = '' }) => {
  const [tab, setTab] = useState<TabKey>('timeline');
  const [searchTerm, setSearchTerm] = useState('');
  const [onlyIocRows, setOnlyIocRows] = useState(false);
  const [stixJson, setStixJson] = useState<string>('');
  const [stixError, setStixError] = useState<string>('');
  const [copilotQ, setCopilotQ] = useState('');
  const [copilotBusy, setCopilotBusy] = useState(false);
  const [copilotErr, setCopilotErr] = useState('');
  const [copilotHistory, setCopilotHistory] = useState<CaseAskResponse[]>(activeCase.copilot_history || []);
  const [soarUrl, setSoarUrl] = useState('');
  const [soarFormat, setSoarFormat] = useState<'jira' | 'slack' | 'teams' | 'thehive'>('jira');
  const [soarAllowInternal, setSoarAllowInternal] = useState(false);
  const [soarConfirmed, setSoarConfirmed] = useState(false);
  const [soarBusy, setSoarBusy] = useState(false);
  const [soarMsg, setSoarMsg] = useState('');
  const [soarErr, setSoarErr] = useState('');
  const [sshHost, setSshHost] = useState('');
  const [sshUser, setSshUser] = useState('ubuntu');
  const [sshPass, setSshPass] = useState('');
  const [sshCmd, setSshCmd] = useState('iptables -A OUTPUT -d 10.10.10.50 -j DROP');
  const [sshConfirm, setSshConfirm] = useState(false);
  const [triageNotes, setTriageNotes] = useState(activeCase.notes || '');
  const [iocVerdicts, setIocVerdicts] = useState<Record<string, string>>(activeCase.ioc_verdicts || {});
  const [triageMsg, setTriageMsg] = useState('');
  const [triageErr, setTriageErr] = useState('');
  const [triageBusy, setTriageBusy] = useState(false);
  const [localIntel, setLocalIntel] = useState<CaseDetail['threat_intel']>(activeCase.threat_intel || {});
  const [enrichBusy, setEnrichBusy] = useState(false);
  const [enrichMsg, setEnrichMsg] = useState('');
  const [reanalyzeBusy, setReanalyzeBusy] = useState(false);
  const [resumeBusy, setResumeBusy] = useState(false);

  useEffect(() => {
    setCopilotHistory(activeCase.copilot_history || []);
    setCopilotErr('');
    setTriageNotes(activeCase.notes || '');
    setIocVerdicts(activeCase.ioc_verdicts || {});
    setTriageMsg('');
    setTriageErr('');
    setLocalIntel(activeCase.threat_intel || {});
    setEnrichMsg('');
  }, [activeCase.id, activeCase.notes, activeCase.ioc_verdicts, activeCase.threat_intel, activeCase.copilot_history]);

  const artifacts = activeCase.artifacts || [];
  const uniqueIocs = useMemo(
    () => Array.from(new Set(artifacts.map((a) => a.ioc_detected).filter((x): x is string => Boolean(x)))),
    [artifacts],
  );
  const ttps = useMemo(
    () =>
      extractTtps(artifacts, [
        activeCase.report || '',
        activeCase.timeline || '',
        activeCase.endpoint_summary || '',
        activeCase.network_summary || '',
        activeCase.memory_summary || '',
        activeCase.email_summary || '',
      ]),
    [artifacts, activeCase],
  );
  const sourceTypes = useMemo(() => new Set(artifacts.map((a) => a.source_type)), [artifacts]);
  const isPersisted = Boolean(
    activeCase.id && !activeCase.id.startsWith('live-') && !activeCase.id.startsWith('watch-'),
  );

  const filteredArtifacts = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    return artifacts.filter((a) => {
      if (onlyIocRows && !a.ioc_detected) return false;
      if (!q) return true;
      return (
        a.details.toLowerCase().includes(q) ||
        a.source_type.toLowerCase().includes(q) ||
        (a.host || '').toLowerCase().includes(q) ||
        (a.user || '').toLowerCase().includes(q) ||
        (a.ioc_detected || '').toLowerCase().includes(q)
      );
    });
  }, [artifacts, onlyIocRows, searchTerm]);

  useEffect(() => {
    if (tab !== 'report') return;
    let cancelled = false;
    setStixError('');
    const loadStix = async () => {
      try {
        const isPersistedCase =
          activeCase.id && !activeCase.id.startsWith('live-') && !activeCase.id.startsWith('watch-');
        const txt = isPersistedCase
          ? await api.fetchCaseStix(activeCase.id)
          : await api.fetchAdHocStix(artifacts, activeCase.report || '');
        if (!cancelled) setStixJson(txt);
      } catch (e) {
        if (!cancelled) setStixError(e instanceof Error ? e.message : String(e));
      }
    };
    loadStix();
    return () => {
      cancelled = true;
    };
  }, [tab, activeCase.id, activeCase.report, artifacts]);

  const formattedTicket = useMemo(() => {
    const raw = (activeCase.jira_ticket || '').trim();
    if (!raw) return null;
    try {
      return { isJson: true, text: JSON.stringify(JSON.parse(raw), null, 2) };
    } catch {
      return { isJson: false, text: raw };
    }
  }, [activeCase.jira_ticket]);

  const tabs: { key: TabKey; label: string; icon: React.ReactNode }[] = [
    { key: 'timeline', label: 'Timeline', icon: <Activity size={14} /> },
    { key: 'graph', label: 'Attack Graph', icon: <Network size={14} /> },
    { key: 'attck', label: 'ATT&CK Matrix', icon: <Grid size={14} /> },
    { key: 'agents', label: 'Agent Summaries', icon: <Bot size={14} /> },
    { key: 'iocs', label: `IOCs & Evidence (${artifacts.length})`, icon: <Crosshair size={14} /> },
    { key: 'intel', label: 'Threat Intel', icon: <Globe size={14} /> },
    { key: 'remediation', label: 'SOAR Remediation', icon: <ShieldAlert size={14} /> },
    { key: 'hunting', label: 'Threat Hunting', icon: <Search size={14} /> },
    { key: 'ticket', label: 'SOC Ticket', icon: <Ticket size={14} /> },
    { key: 'report', label: 'Report & STIX 2.1', icon: <FileText size={14} /> },
    { key: 'copilot', label: 'Ask SENTINEL', icon: <MessageSquare size={14} /> },
  ];

  const handleAskCopilot = async (questionText: string) => {
    const q = questionText.trim();
    if (!q || copilotBusy) return;
    setCopilotBusy(true);
    setCopilotErr('');
    try {
      const resp = await api.askCaseCopilot(
        activeCase.id,
        q,
        selectedLlmModel || activeCase.llm_model,
        activeCase,
        copilotHistory,
      );
      setCopilotHistory((prev) => [...prev, resp]);
      setCopilotQ('');
    } catch (err) {
      setCopilotErr(err instanceof Error ? err.message : String(err));
    } finally {
      setCopilotBusy(false);
    }
  };

  const reportText = activeCase.report || 'No report generated.';
  const remediationText = activeCase.remediation_plan || '';
  const huntText = activeCase.threat_hunt_queries || '';
  const intelEntries = Object.entries(localIntel || {});

  return (
    <div>
      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">Artifacts Parsed</div>
          <div className="kpi-value" style={{ color: '#22d3ee' }}>{artifacts.length}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Unique IOCs</div>
          <div className="kpi-value" style={{ color: '#fb7185' }}>{uniqueIocs.length}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">MITRE ATT&amp;CK TTPs</div>
          <div className="kpi-value" style={{ color: '#c4b5fd' }}>{ttps.length || '—'}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Source Types</div>
          <div className="kpi-value" style={{ color: '#38bdf8' }}>{sourceTypes.size}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Case Status / Severity</div>
          <div className="kpi-value" style={{ color: '#fbbf24', fontSize: '1.05rem', marginTop: '7px' }}>
            {activeCase.elapsed_label || activeCase.status}
            {activeCase.severity ? ` • ${activeCase.severity}` : ''}
          </div>
          {isPersisted && onResumed && (activeCase.status === 'FAILED' || activeCase.status === 'INTERRUPTED') && (artifacts.length > 0 || (activeCase.checkpoint?.completed_nodes?.length || 0) > 0) && (
            <button
              type="button"
              className="btn btn-primary btn-sm"
              style={{ marginTop: '8px', marginRight: '6px', fontSize: '0.72rem' }}
              disabled={resumeBusy}
              onClick={async () => {
                setResumeBusy(true);
                try {
                  const res = await api.resumeCase(
                    activeCase.id,
                    selectedLlmModel || activeCase.llm_model,
                    vtKey,
                    abuseKey,
                  );
                  onResumed(res.case_id);
                } catch {
                  // Ignore inline
                } finally {
                  setResumeBusy(false);
                }
              }}
            >
              {resumeBusy
                ? 'Resuming...'
                : `Resume Checkpoint (${activeCase.checkpoint?.completed_nodes?.length || 1}/10)`}
            </button>
          )}
          {isPersisted && onReanalyzed && artifacts.length > 0 && (
            <button
              type="button"
              className="btn btn-sm"
              style={{ marginTop: '8px', fontSize: '0.72rem' }}
              disabled={reanalyzeBusy}
              onClick={async () => {
                setReanalyzeBusy(true);
                try {
                  const res = await api.reanalyzeCase(
                    activeCase.id,
                    selectedLlmModel || activeCase.llm_model,
                    vtKey,
                    abuseKey,
                  );
                  onReanalyzed(res.case_id);
                } catch {
                  // Ignore inline; error surfaced elsewhere if needed
                } finally {
                  setReanalyzeBusy(false);
                }
              }}
            >
              {reanalyzeBusy ? 'Queuing LLM...' : 'Re-Analyze with Full LLM'}
            </button>
          )}
        </div>
      </div>

      <div className="tabs-bar">
        {tabs.map((t) => (
          <button
            key={t.key}
            type="button"
            className={`tab-btn ${tab === t.key ? 'active' : ''}`}
            onClick={() => setTab(t.key)}
          >
            {t.icon}
            {t.label}
          </button>
        ))}
      </div>

      {tab === 'timeline' && (() => {
        const procArts = artifacts.filter((a) =>
          ['EVTX_4688', 'EVTX_SYSMON_1', 'LINUX_AUDITD_EXECVE', 'HOST_PROCESS', 'MEM_CMDLINE', 'OSQUERY_EVENT', 'BINARY_PE', 'BINARY_ELF', 'BINARY_MACHO'].includes(a.source_type),
        );
        const byHost = new Map<string, typeof procArts>();
        for (const p of procArts) {
          const h = p.host || 'UNKNOWN_HOST';
          const list = byHost.get(h) || [];
          list.push(p);
          byHost.set(h, list);
        }
        return (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
          <TimelineChartView artifacts={artifacts} />
          {procArts.length > 0 && (
            <div className="panel-card">
              <div className="panel-card-header">
                <h3 className="panel-title">Process Execution &amp; Binary Lineage ({procArts.length})</h3>
                <span className="status-pill online">{byHost.size} Host(s)</span>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', maxHeight: '320px', overflowY: 'auto' }}>
                {Array.from(byHost.entries()).map(([hostName, events]) => (
                  <div key={hostName} style={{ padding: '10px', borderRadius: '8px', background: '#070b14', border: '1px solid var(--border-subtle)' }}>
                    <div className="mono" style={{ fontSize: '0.78rem', fontWeight: 700, color: '#38bdf8', marginBottom: '6px' }}>
                      Host: {hostName} ({events.length} execution events)
                    </div>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '5px', paddingLeft: '12px', borderLeft: '2px solid rgba(56, 189, 248, 0.35)' }}>
                      {events.slice(0, 25).map((ev, i) => (
                        <div key={i} style={{ fontSize: '0.77rem', color: '#e2e8f0', wordBreak: 'break-word' }}>
                          <span className="mono" style={{ color: 'var(--text-muted)' }}>{ev.timestamp}</span>{' '}
                          <span className="chip">{ev.source_type}</span>{' '}
                          {ev.user && <span className="mono" style={{ color: '#94a3b8' }}>[{ev.user}] </span>}
                          <span>{ev.details}</span>
                          {ev.ioc_detected && <span className="chip chip-ioc" style={{ marginLeft: '6px' }}>{ev.ioc_detected}</span>}
                        </div>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
          <div className="panel-card">
            <div className="panel-card-header">
              <h3 className="panel-title">Correlated Incident Narrative</h3>
              <span className="status-pill warn">CHRONOLOGICAL FUSION</span>
            </div>
            <MarkdownView content={activeCase.timeline || 'No timeline narrative generated.'} />
          </div>
        </div>
        );
      })()}

      {tab === 'graph' && <AttackGraphView artifacts={artifacts} />}

      {tab === 'agents' && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(360px, 1fr))', gap: '14px' }}>
          {[
            { title: 'Endpoint / Cloud Analyst', text: activeCase.endpoint_summary, accent: '#38bdf8' },
            { title: 'Network Analyst', text: activeCase.network_summary, accent: '#10b981' },
            { title: 'Memory Forensics Analyst', text: activeCase.memory_summary, accent: '#a78bfa' },
            { title: 'Email / Phishing Analyst', text: activeCase.email_summary, accent: '#f59e0b' },
          ].map((card) => (
            <div key={card.title} className="panel-card" style={{ borderTop: `3px solid ${card.accent}` }}>
              <div className="panel-card-header">
                <h3 className="panel-title">{card.title}</h3>
              </div>
              <MarkdownView content={card.text || 'No artifacts routed to this specialist.'} />
            </div>
          ))}
        </div>
      )}

      {tab === 'iocs' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
          <div className="panel-card">
            <div className="panel-card-header" style={{ flexWrap: 'wrap' }}>
              <h3 className="panel-title">Extracted IOCs, Verdicts &amp; MITRE ATT&amp;CK Techniques</h3>
              {isPersisted && (
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  disabled={triageBusy}
                  onClick={async () => {
                    setTriageBusy(true);
                    setTriageErr('');
                    setTriageMsg('');
                    try {
                      await api.updateCaseTriage(activeCase.id, { notes: triageNotes, ioc_verdicts: iocVerdicts });
                      setTriageMsg('Saved IOC verdicts and analyst notes to case archive.');
                    } catch (e) {
                      setTriageErr(e instanceof Error ? e.message : String(e));
                    } finally {
                      setTriageBusy(false);
                    }
                  }}
                >
                  {triageBusy ? 'Saving...' : 'Save Notes & Verdicts'}
                </button>
              )}
            </div>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px', marginBottom: ttps.length ? '12px' : '0' }}>
              {uniqueIocs.length ? (
                uniqueIocs.map((ioc) => {
                  const v = iocVerdicts[ioc] || '';
                  return (
                    <div key={ioc} style={{ display: 'inline-flex', alignItems: 'center', gap: '4px', background: '#070b14', padding: '3px 6px', borderRadius: '6px', border: '1px solid var(--border-subtle)' }}>
                      <span className="chip chip-ioc" style={{ margin: 0 }}>{ioc}</span>
                      {onPivotIoc && (
                        <button
                          type="button"
                          className="btn btn-sm"
                          style={{ padding: '2px 6px', fontSize: '0.7rem' }}
                          title="Search this IOC across all archived cases"
                          onClick={() => onPivotIoc(ioc)}
                        >
                          Pivot
                        </button>
                      )}
                      {onPromoteToSigma && (
                        <button
                          type="button"
                          className="btn btn-sm"
                          style={{ padding: '2px 6px', fontSize: '0.7rem' }}
                          title="Generate a Sigma rule from this finding and open it in Rule Studio"
                          onClick={async () => {
                            const sampleArt = artifacts.find((a) => a.ioc_detected === ioc);
                            try {
                              const synth = await api.synthesizeSigmaRule({
                                indicator: ioc,
                                source_type: sampleArt?.source_type || '',
                                details: sampleArt?.details || '',
                              });
                              onPromoteToSigma({
                                filename: synth.filename,
                                content: synth.content,
                                sampleText: sampleArt?.details || ioc,
                              });
                            } catch (e) {
                              setTriageErr(e instanceof Error ? e.message : String(e));
                            }
                          }}
                        >
                          + Sigma Rule
                        </button>
                      )}
                      {isPersisted && (
                        <select
                          aria-label={`Verdict for ${ioc}`}
                          className="select"
                          style={{ padding: '2px 6px', fontSize: '0.72rem', width: 'auto', minWidth: '92px' }}
                          value={v}
                          onChange={(e) =>
                            setIocVerdicts((prev) => ({ ...prev, [ioc]: e.target.value }))
                          }
                        >
                          <option value="">Unreviewed</option>
                          <option value="CONFIRMED">Confirmed</option>
                          <option value="INVESTIGATING">Investigating</option>
                          <option value="BENIGN">Benign</option>
                        </select>
                      )}
                    </div>
                  );
                })
              ) : (
                <span style={{ color: 'var(--text-muted)', fontSize: '0.84rem' }}>No IOC indicators detected.</span>
              )}
            </div>
            {ttps.length > 0 && (
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '7px', paddingTop: '10px', borderTop: '1px solid var(--border-subtle)' }}>
                {ttps.map((ttp) => (
                  <span key={ttp} className="chip chip-ttp">{ttp}</span>
                ))}
              </div>
            )}
            {isPersisted && (
              <div style={{ marginTop: '12px', paddingTop: '10px', borderTop: '1px solid var(--border-subtle)' }}>
                <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>
                  Analyst Investigation Notes (Included in Chain-of-Custody &amp; Printable Reports)
                </label>
                <textarea
                  className="input"
                  rows={2}
                  placeholder="Document attribution notes, false-positive justifications, or containment tickets..."
                  value={triageNotes}
                  onChange={(e) => setTriageNotes(e.target.value)}
                />
                {triageMsg && <div style={{ color: '#6ee7b7', fontSize: '0.78rem', marginTop: '6px' }}>{triageMsg}</div>}
                {triageErr && <div style={{ color: '#fda4af', fontSize: '0.78rem', marginTop: '6px' }}>{triageErr}</div>}
              </div>
            )}
          </div>

          <div className="panel-card">
            <div className="panel-card-header" style={{ flexWrap: 'wrap' }}>
              <h3 className="panel-title">Normalized Forensic Evidence Log ({filteredArtifacts.length})</h3>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() =>
                    downloadTextFile(
                      `sentinel_artifacts_${activeCase.id.slice(0, 8)}.csv`,
                      artifactsToCsv(filteredArtifacts),
                      'text/csv',
                    )
                  }
                >
                  <Download size={12} /> CSV
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() =>
                    downloadTextFile(
                      `sentinel_artifacts_${activeCase.id.slice(0, 8)}.jsonl`,
                      artifactsToJsonl(filteredArtifacts),
                      'application/x-ndjson',
                    )
                  }
                >
                  <Download size={12} /> JSONL
                </button>
                <label style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', fontSize: '0.8rem', color: 'var(--text-secondary)', cursor: 'pointer' }}>
                  <input type="checkbox" checked={onlyIocRows} onChange={(e) => setOnlyIocRows(e.target.checked)} />
                  IOC Alerts Only
                </label>
                <input
                  className="input"
                  style={{ width: '240px' }}
                  placeholder="Filter details, host, user, IOC..."
                  value={searchTerm}
                  onChange={(e) => setSearchTerm(e.target.value)}
                />
              </div>
            </div>
            <div style={{ overflowX: 'auto', maxHeight: '460px' }}>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>UTC Timestamp</th>
                    <th>Source Type</th>
                    <th>Host</th>
                    <th>User</th>
                    <th>IOC</th>
                    <th>Details</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredArtifacts.map((a, idx) => (
                    <tr key={`${a.timestamp}-${idx}`}>
                      <td className="mono" style={{ whiteSpace: 'nowrap', color: '#94a3b8' }}>{a.timestamp}</td>
                      <td><span className="chip">{a.source_type}</span></td>
                      <td className="mono">{a.host || '—'}</td>
                      <td className="mono">{a.user || '—'}</td>
                      <td>{a.ioc_detected ? <span className="chip chip-ioc">{a.ioc_detected}</span> : '—'}</td>
                      <td style={{ color: '#e2e8f0', maxWidth: '520px', wordBreak: 'break-word' }}>{a.details}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {tab === 'intel' && (
        <div className="panel-card">
          <div className="panel-card-header" style={{ flexWrap: 'wrap' }}>
            <h3 className="panel-title">Threat Intelligence Enrichment (Offline Feeds &amp; Opt-In APIs)</h3>
            <div style={{ display: 'flex', gap: '8px', alignItems: 'center', flexWrap: 'wrap' }}>
              <span className="status-pill online">{intelEntries.length ? `${intelEntries.length} ENRICHED` : 'AIR-GAPPED'}</span>
              {isPersisted && (
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  disabled={enrichBusy}
                  onClick={async () => {
                    setEnrichBusy(true);
                    setEnrichMsg('');
                    try {
                      const res = await api.enrichCase(activeCase.id, vtKey, abuseKey);
                      setLocalIntel(res.threat_intel as CaseDetail['threat_intel']);
                      setEnrichMsg(`Refreshed threat intel across ${res.enriched_count} IOC(s).`);
                    } catch (err) {
                      setEnrichMsg(err instanceof Error ? err.message : String(err));
                    } finally {
                      setEnrichBusy(false);
                    }
                  }}
                >
                  {enrichBusy ? 'Enriching...' : 'Re-Enrich Threat Intel'}
                </button>
              )}
            </div>
          </div>
          {enrichMsg && <p style={{ color: '#6ee7b7', fontSize: '0.82rem', margin: '0 0 10px 0' }}>{enrichMsg}</p>}
          {intelEntries.length === 0 ? (
            <p style={{ color: 'var(--text-secondary)', fontSize: '0.86rem' }}>
              No offline feed matches or external threat intelligence APIs were triggered. Import local CSV/JSON/STIX feeds under Rules &amp; Stack for air-gapped enrichment, or supply VirusTotal/AbuseIPDB keys in the sidebar.
            </p>
          ) : (
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: '12px' }}>
              {intelEntries.map(([ioc, entry]) => (
                <div key={ioc} className="panel-card" style={{ background: '#070b14' }}>
                  <div className="mono" style={{ fontWeight: 700, marginBottom: '10px', color: '#f8fafc' }}>{ioc}</div>
                  {entry.offline_feeds && entry.offline_feeds.length > 0 && (
                    <div style={{ marginBottom: '10px', display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
                      {entry.offline_feeds.map((of, i) => (
                        <span key={i} className="chip chip-ioc">
                          Offline: {of.feed_name} ({of.threat_type || 'IOC'} {of.confidence ?? 80}%)
                        </span>
                      ))}
                    </div>
                  )}
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px', fontSize: '0.8rem' }}>
                    <div>
                      <div style={{ color: 'var(--text-muted)', marginBottom: '4px' }}>
                        VirusTotal {entry.virustotal?.cached ? '(Cached)' : ''}
                      </div>
                      {entry.virustotal && !entry.virustotal.error ? (
                        <div>
                          <span className={`chip ${(entry.virustotal.malicious || 0) > 0 ? 'chip-ioc' : 'chip-ok'}`}>
                            {(entry.virustotal.malicious || 0) > 0 ? `${entry.virustotal.malicious} detections` : 'Clean'}
                          </span>
                          <div style={{ color: 'var(--text-muted)', fontSize: '0.74rem', marginTop: '4px' }}>
                            Harmless: {entry.virustotal.harmless ?? 0}
                          </div>
                        </div>
                      ) : (
                        <span style={{ color: 'var(--text-muted)' }}>{entry.virustotal?.error || 'Not queried'}</span>
                      )}
                    </div>
                    <div>
                      <div style={{ color: 'var(--text-muted)', marginBottom: '4px' }}>
                        AbuseIPDB {entry.abuseipdb?.cached ? '(Cached)' : ''}
                      </div>
                      {entry.abuseipdb && !entry.abuseipdb.error ? (
                        <div>
                          <span className={`chip ${(entry.abuseipdb.confidence_score || 0) > 50 ? 'chip-ioc' : 'chip-ok'}`}>
                            Score: {entry.abuseipdb.confidence_score ?? 0}%
                          </span>
                          <div style={{ color: 'var(--text-muted)', fontSize: '0.74rem', marginTop: '4px' }}>
                            Reports: {entry.abuseipdb.total_reports ?? 0}
                          </div>
                        </div>
                      ) : (
                        <span style={{ color: 'var(--text-muted)' }}>{entry.abuseipdb?.error || 'IPs only'}</span>
                      )}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {tab === 'remediation' && (
        <div className="panel-card">
          <div className="panel-card-header">
            <h3 className="panel-title">SOAR Containment Playbook &amp; Custom Rules</h3>
            {remediationText && (
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => downloadTextFile(`sentinel_remediation_${activeCase.id.slice(0, 8)}.md`, remediationText, 'text/markdown')}
              >
                <Download size={13} /> Export Markdown
              </button>
            )}
          </div>
          <MarkdownView content={remediationText || 'No SOAR remediation plan generated yet.'} />
        </div>
      )}

      {tab === 'hunting' && (
        <div className="panel-card">
          <div className="panel-card-header">
            <h3 className="panel-title">SIEM Threat Hunting Queries (SPL / KQL / EQL)</h3>
            {huntText && (
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => downloadTextFile(`sentinel_hunts_${activeCase.id.slice(0, 8)}.md`, huntText, 'text/markdown')}
              >
                <Download size={13} /> Export Queries
              </button>
            )}
          </div>
          <MarkdownView content={huntText || 'No SIEM threat hunting queries generated yet.'} />
        </div>
      )}

      {tab === 'ticket' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
          <div className="panel-card">
            <div className="panel-card-header">
              <h3 className="panel-title">Schema-Validated SOC Ticket (Jira / ServiceNow JSON)</h3>
              {formattedTicket && (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => downloadTextFile(`sentinel_ticket_${activeCase.id.slice(0, 8)}.json`, formattedTicket.text, 'application/json')}
                >
                  <Download size={13} /> Download JSON
                </button>
              )}
            </div>
            {formattedTicket ? (
              formattedTicket.isJson ? (
                <CodeBlock lang="json" code={formattedTicket.text} />
              ) : (
                <MarkdownView content={formattedTicket.text} />
              )
            ) : (
              <p style={{ color: 'var(--text-muted)', fontSize: '0.85rem' }}>No SOC ticket payload generated.</p>
            )}
          </div>

          <div className="panel-card" style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
            <div className="panel-card-header">
              <h3 className="panel-title">Human-in-the-Loop SOAR Ticket &amp; Alert Webhook Dispatch</h3>
              <span className="status-pill warn">Explicit Approval Required</span>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 165px auto auto', gap: '10px', alignItems: 'end' }}>
              <div>
                <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>
                  Jira / Slack / MS Teams / TheHive Webhook URL
                </label>
                <input
                  aria-label="SOAR Webhook URL"
                  className="input mono"
                  placeholder="https://hooks.slack.com/services/... or https://jira.corp/rest/api/2/issue"
                  value={soarUrl}
                  onChange={(e) => setSoarUrl(e.target.value)}
                />
              </div>
              <div>
                <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>
                  Payload Format
                </label>
                <select
                  aria-label="SOAR Payload Format"
                  className="select"
                  value={soarFormat}
                  onChange={(e) => setSoarFormat(e.target.value as 'jira' | 'slack' | 'teams' | 'thehive')}
                >
                  <option value="jira">Jira REST JSON</option>
                  <option value="slack">Slack Block Kit</option>
                  <option value="teams">MS Teams Card</option>
                  <option value="thehive">TheHive Alert</option>
                </select>
              </div>
              <button
                type="button"
                className="btn"
                disabled={soarBusy || !soarUrl.trim()}
                onClick={async () => {
                  setSoarBusy(true);
                  setSoarErr('');
                  setSoarMsg('');
                  try {
                    const r = await api.dispatchSoarAction(activeCase.id, {
                      action_type: 'ticket_webhook',
                      payload_format: soarFormat,
                      target_url: soarUrl,
                      allow_internal: soarAllowInternal,
                      dry_run: true,
                      confirmed: false,
                      snapshot_context: activeCase,
                    });
                    setSoarMsg(`Dry-run validated (${r.payload_format || soarFormat}) -> Target: ${r.target} (audit-logged).`);
                  } catch (e) {
                    setSoarErr(e instanceof Error ? e.message : String(e));
                  } finally {
                    setSoarBusy(false);
                  }
                }}
              >
                Dry-Run Preview
              </button>
              <button
                type="button"
                className="btn btn-primary"
                disabled={soarBusy || !soarUrl.trim() || !soarConfirmed}
                onClick={async () => {
                  setSoarBusy(true);
                  setSoarErr('');
                  setSoarMsg('');
                  try {
                    const r = await api.dispatchSoarAction(activeCase.id, {
                      action_type: 'ticket_webhook',
                      payload_format: soarFormat,
                      target_url: soarUrl,
                      allow_internal: soarAllowInternal,
                      dry_run: false,
                      confirmed: soarConfirmed,
                      snapshot_context: activeCase,
                    });
                    setSoarMsg(`Dispatched (${r.payload_format || soarFormat}) -> HTTP ${r.http_status} (${r.target})`);
                  } catch (e) {
                    setSoarErr(e instanceof Error ? e.message : String(e));
                  } finally {
                    setSoarBusy(false);
                  }
                }}
              >
                <Send size={13} /> Dispatch Webhook
              </button>
            </div>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '16px', fontSize: '0.8rem' }}>
              <label style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', cursor: 'pointer' }}>
                <input type="checkbox" checked={soarConfirmed} onChange={(e) => setSoarConfirmed(e.target.checked)} />
                I confirm transmitting this SOC alert to the target URL
              </label>
              <label style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', cursor: 'pointer' }}>
                <input type="checkbox" checked={soarAllowInternal} onChange={(e) => setSoarAllowInternal(e.target.checked)} />
                Allow internal/loopback webhook host
              </label>
            </div>

            <div style={{ marginTop: '8px', paddingTop: '10px', borderTop: '1px solid var(--border-subtle)', display: 'flex', flexDirection: 'column', gap: '8px' }}>
              <div style={{ fontSize: '0.8rem', fontWeight: 700, color: '#e2e8f0' }}>
                Approved Remote SSH Firewall Containment (Allowlist &amp; Audit Guarded)
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 140px 140px', gap: '8px' }}>
                <input aria-label="Containment SSH Host" className="input mono" placeholder="Target SSH host/IP" value={sshHost} onChange={(e) => setSshHost(e.target.value)} />
                <input aria-label="Containment SSH User" className="input mono" placeholder="Username" value={sshUser} onChange={(e) => setSshUser(e.target.value)} />
                <input aria-label="Containment SSH Password" type="password" className="input" placeholder="Password" value={sshPass} onChange={(e) => setSshPass(e.target.value)} />
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr auto auto', gap: '8px', alignItems: 'center' }}>
                <input aria-label="Firewall Containment Command" className="input mono" value={sshCmd} onChange={(e) => setSshCmd(e.target.value)} />
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={soarBusy || !sshCmd.trim()}
                  onClick={async () => {
                    setSoarBusy(true);
                    setSoarErr('');
                    setSoarMsg('');
                    try {
                      const r = await api.dispatchSoarAction(activeCase.id, {
                        action_type: 'remote_ssh_contain',
                        ssh_host: sshHost || 'preview-host',
                        command: sshCmd,
                        dry_run: true,
                        confirmed: false,
                        snapshot_context: activeCase,
                      });
                      setSoarMsg(r.note || 'Dry-run validated SSH containment command.');
                    } catch (e) {
                      setSoarErr(e instanceof Error ? e.message : String(e));
                    } finally {
                      setSoarBusy(false);
                    }
                  }}
                >
                  Validate Command
                </button>
                <button
                  type="button"
                  className="btn btn-sm btn-danger"
                  disabled={soarBusy || !sshConfirm || !sshHost.trim() || !sshCmd.trim()}
                  onClick={async () => {
                    setSoarBusy(true);
                    setSoarErr('');
                    setSoarMsg('');
                    try {
                      const r = await api.dispatchSoarAction(activeCase.id, {
                        action_type: 'remote_ssh_contain',
                        ssh_host: sshHost,
                        ssh_username: sshUser,
                        ssh_password: sshPass,
                        command: sshCmd,
                        dry_run: false,
                        confirmed: sshConfirm,
                        snapshot_context: activeCase,
                      });
                      setSoarMsg(`Remote SSH containment (${r.status}, exit=${r.exit_code}): ${r.note}`);
                    } catch (e) {
                      setSoarErr(e instanceof Error ? e.message : String(e));
                    } finally {
                      setSoarBusy(false);
                    }
                  }}
                >
                  Execute Block Rule
                </button>
              </div>
              <label style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', fontSize: '0.78rem', cursor: 'pointer' }}>
                <input type="checkbox" checked={sshConfirm} onChange={(e) => setSshConfirm(e.target.checked)} />
                I confirm executing this validated firewall command over SSH on the target host
              </label>
            </div>
            {soarMsg && (
              <div style={{ padding: '8px 10px', borderRadius: '6px', background: 'rgba(16, 185, 129, 0.1)', color: '#6ee7b7', fontSize: '0.82rem' }}>
                {soarMsg}
              </div>
            )}
            {soarErr && (
              <div style={{ padding: '8px 10px', borderRadius: '6px', background: 'rgba(244, 63, 94, 0.12)', color: '#fda4af', fontSize: '0.82rem' }}>
                {soarErr}
              </div>
            )}
          </div>
        </div>
      )}

      {tab === 'report' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
          <div className="panel-card">
            <div className="panel-card-header" style={{ flexWrap: 'wrap' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
                <h3 className="panel-title">Executive Forensic Incident Report</h3>
                {activeCase.grounding && (
                  <span className={`status-pill ${activeCase.grounding.ungrounded_claims.length > 0 ? 'offline' : 'online'}`}>
                    {activeCase.grounding.ungrounded_claims.length > 0
                      ? `Ungrounded Claims (${activeCase.grounding.ungrounded_claims.length})`
                      : `Evidence Grounded (${Math.round(activeCase.grounding.grounding_score * 100)}%)`}
                  </span>
                )}
              </div>
              <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
                {isPersisted && (
                  <>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => api.downloadCustodyZip(activeCase.id, false).catch((err) => setStixError(String(err)))}
                    >
                      <Download size={13} /> Chain-of-Custody (.zip)
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm"
                      title="Export Chain-of-Custody ZIP with internal IPs, tokens, and email PII masked"
                      onClick={() => api.downloadCustodyZip(activeCase.id, true).catch((err) => setStixError(String(err)))}
                    >
                      <Download size={13} /> Sanitized Custody (.zip)
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => api.downloadCaseSarif(activeCase.id).catch((err) => setStixError(String(err)))}
                    >
                      <Download size={13} /> SARIF 2.1.0 (.sarif)
                    </button>
                  </>
                )}
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() =>
                    downloadTextFile(
                      `sentinel_report_${activeCase.id.slice(0, 8)}.html`,
                      buildPrintableHtmlReport({ ...activeCase, notes: triageNotes, ioc_verdicts: iocVerdicts }, uniqueIocs, ttps, reportText),
                      'text/html',
                    )
                  }
                >
                  <Download size={13} /> Printable Report (.html)
                </button>
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  onClick={() => downloadTextFile(`sentinel_report_${activeCase.id.slice(0, 8)}.md`, reportText, 'text/markdown')}
                >
                  <Download size={13} /> Download Report (.md)
                </button>
              </div>
            </div>
            <MarkdownView content={reportText} />
          </div>

          {activeCase.ingest_hashes && activeCase.ingest_hashes.length > 0 && (
            <div className="panel-card">
              <div className="panel-card-header">
                <h3 className="panel-title">Evidence File Integrity (Ingest-Time SHA-256)</h3>
              </div>
              <div style={{ overflowX: 'auto' }}>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Evidence File</th>
                      <th>SHA-256 Digest</th>
                      <th>Bytes</th>
                      <th>Ingested UTC</th>
                    </tr>
                  </thead>
                  <tbody>
                    {activeCase.ingest_hashes.map((h, i) => (
                      <tr key={`${h.sha256}-${i}`}>
                        <td className="mono">{h.filename}</td>
                        <td className="mono" style={{ fontSize: '0.74rem' }}>{h.sha256}</td>
                        <td className="mono">{h.bytes}</td>
                        <td className="mono" style={{ color: '#94a3b8' }}>{h.ingested_at}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          <div className="panel-card">
            <div className="panel-card-header">
              <h3 className="panel-title">OASIS STIX 2.1 Threat Intelligence Bundle</h3>
              {stixJson && (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => downloadTextFile(`sentinel_stix_${activeCase.id.slice(0, 8)}.json`, stixJson, 'application/json')}
                >
                  <Download size={13} /> Export STIX 2.1 (.json)
                </button>
              )}
            </div>
            {stixError ? (
              <p style={{ color: '#fda4af', fontSize: '0.85rem' }}>{stixError}</p>
            ) : (
              <CodeBlock lang="json" code={stixJson || '// Generating STIX 2.1 bundle...'} />
            )}
          </div>
        </div>
      )}

      {tab === 'attck' && (
        <AttckMatrixView
          caseId={activeCase.id}
          artifacts={artifacts}
          reportText={reportText}
          summaryTexts={[
            activeCase.timeline || '',
            activeCase.endpoint_summary || '',
            activeCase.network_summary || '',
            activeCase.memory_summary || '',
            activeCase.email_summary || '',
          ]}
        />
      )}

      {tab === 'copilot' && (
        <div className="panel-card" style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
          <div className="panel-card-header">
            <h3 className="panel-title">
              <MessageSquare size={16} color="#34d399" />
              Ask SENTINEL Copilot ({selectedLlmModel || activeCase.llm_model})
            </h3>
            <span className="status-pill online">Grounded in {artifacts.length} Case Artifacts</span>
          </div>

          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
            {[
              'What was the initial access vector and first compromised host?',
              'List all unique IOCs, attacker IPs, and persistence actions.',
              'Summarize the highest-priority containment commands to run first.',
            ].map((prompt) => (
              <button
                key={prompt}
                type="button"
                className="btn btn-sm"
                disabled={copilotBusy}
                onClick={() => handleAskCopilot(prompt)}
              >
                {prompt}
              </button>
            ))}
          </div>

          {copilotHistory.length > 0 && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', maxHeight: '380px', overflowY: 'auto' }}>
              {copilotHistory.map((item, idx) => (
                <div key={idx} style={{ display: 'flex', flexDirection: 'column', gap: '6px', padding: '10px 12px', borderRadius: '8px', background: '#080d19', border: '1px solid var(--border-subtle)' }}>
                  <div style={{ fontSize: '0.83rem', fontWeight: 700, color: '#38bdf8' }}>
                    Q: {item.question}
                  </div>
                  <div style={{ fontSize: '0.82rem' }}>
                    <MarkdownView content={item.answer} />
                  </div>
                  <div className="mono" style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>
                    Model: {item.llm_model} • Evidence context: {item.referenced_artifacts} ranked artifacts
                  </div>
                </div>
              ))}
            </div>
          )}

          <form
            onSubmit={(e) => {
              e.preventDefault();
              handleAskCopilot(copilotQ);
            }}
            style={{ display: 'flex', gap: '8px' }}
          >
            <input
              className="input"
              placeholder="Ask a follow-up question about hosts, users, IPs, decoded commands, or attack timeline..."
              value={copilotQ}
              onChange={(e) => setCopilotQ(e.target.value)}
            />
            <button type="submit" className="btn btn-primary" disabled={copilotBusy || !copilotQ.trim()}>
              <Send size={14} /> {copilotBusy ? 'Thinking...' : 'Ask'}
            </button>
          </form>

          {copilotErr && (
            <div style={{ padding: '9px 12px', borderRadius: '8px', background: 'rgba(244, 63, 94, 0.12)', border: '1px solid rgba(244, 63, 94, 0.35)', color: '#fda4af', fontSize: '0.82rem' }}>
              {copilotErr}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
