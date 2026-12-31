import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  Bot,
  Crosshair,
  Download,
  FileText,
  Globe,
  Network,
  Search,
  ShieldAlert,
  Ticket,
} from 'lucide-react';
import { api, downloadTextFile, extractTtps } from '../api';
import type { CaseDetail } from '../types';
import { AttackGraphView } from './AttackGraphView';
import { CodeBlock, MarkdownView } from './MarkdownView';
import { TimelineChartView } from './TimelineChartView';

type TabKey =
  | 'timeline'
  | 'graph'
  | 'agents'
  | 'iocs'
  | 'intel'
  | 'remediation'
  | 'hunting'
  | 'ticket'
  | 'report';

export const InvestigationResults: React.FC<{ activeCase: CaseDetail }> = ({ activeCase }) => {
  const [tab, setTab] = useState<TabKey>('timeline');
  const [searchTerm, setSearchTerm] = useState('');
  const [onlyIocRows, setOnlyIocRows] = useState(false);
  const [stixJson, setStixJson] = useState<string>('');
  const [stixError, setStixError] = useState<string>('');

  const artifacts = activeCase.artifacts || [];
  const uniqueIocs = useMemo(
    () => Array.from(new Set(artifacts.map((a) => a.ioc_detected).filter((x): x is string => Boolean(x)))),
    [artifacts],
  );
  const ttps = useMemo(() => extractTtps(artifacts), [artifacts]);
  const sourceTypes = useMemo(() => new Set(artifacts.map((a) => a.source_type)), [artifacts]);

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
    { key: 'agents', label: 'Agent Summaries', icon: <Bot size={14} /> },
    { key: 'iocs', label: `IOCs & Evidence (${artifacts.length})`, icon: <Crosshair size={14} /> },
    { key: 'intel', label: 'Threat Intel', icon: <Globe size={14} /> },
    { key: 'remediation', label: 'SOAR Remediation', icon: <ShieldAlert size={14} /> },
    { key: 'hunting', label: 'Threat Hunting', icon: <Search size={14} /> },
    { key: 'ticket', label: 'SOC Ticket', icon: <Ticket size={14} /> },
    { key: 'report', label: 'Report & STIX 2.1', icon: <FileText size={14} /> },
  ];

  const reportText = activeCase.report || 'No report generated.';
  const remediationText = activeCase.remediation_plan || '';
  const huntText = activeCase.threat_hunt_queries || '';
  const intelEntries = Object.entries(activeCase.threat_intel || {});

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
          <div className="kpi-label">Case Status / Time</div>
          <div className="kpi-value" style={{ color: '#fbbf24', fontSize: '1.15rem', marginTop: '7px' }}>
            {activeCase.elapsed_label || activeCase.status}
          </div>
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

      {tab === 'timeline' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
          <TimelineChartView artifacts={artifacts} />
          <div className="panel-card">
            <div className="panel-card-header">
              <h3 className="panel-title">Correlated Incident Narrative</h3>
              <span className="status-pill warn">CHRONOLOGICAL FUSION</span>
            </div>
            <MarkdownView content={activeCase.timeline || 'No timeline narrative generated.'} />
          </div>
        </div>
      )}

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
            <div className="panel-card-header">
              <h3 className="panel-title">Extracted IOCs &amp; MITRE ATT&amp;CK Techniques</h3>
            </div>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '7px', marginBottom: ttps.length ? '12px' : '0' }}>
              {uniqueIocs.length ? (
                uniqueIocs.map((ioc) => (
                  <span key={ioc} className="chip chip-ioc">{ioc}</span>
                ))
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
          </div>

          <div className="panel-card">
            <div className="panel-card-header" style={{ flexWrap: 'wrap' }}>
              <h3 className="panel-title">Normalized Forensic Evidence Log ({filteredArtifacts.length})</h3>
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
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
          <div className="panel-card-header">
            <h3 className="panel-title">External Threat Intelligence Enrichment (Opt-In)</h3>
            <span className="status-pill online">{intelEntries.length ? `${intelEntries.length} QUERIED` : 'AIR-GAPPED'}</span>
          </div>
          {intelEntries.length === 0 ? (
            <p style={{ color: 'var(--text-secondary)', fontSize: '0.86rem' }}>
              No external threat intelligence APIs were queried (default air-gapped posture). Supply VirusTotal or AbuseIPDB API keys in the sidebar before running an investigation to enable enrichment.
            </p>
          ) : (
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: '12px' }}>
              {intelEntries.map(([ioc, entry]) => (
                <div key={ioc} className="panel-card" style={{ background: '#070b14' }}>
                  <div className="mono" style={{ fontWeight: 700, marginBottom: '10px', color: '#f8fafc' }}>{ioc}</div>
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px', fontSize: '0.8rem' }}>
                    <div>
                      <div style={{ color: 'var(--text-muted)', marginBottom: '4px' }}>VirusTotal</div>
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
                      <div style={{ color: 'var(--text-muted)', marginBottom: '4px' }}>AbuseIPDB</div>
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
      )}

      {tab === 'report' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
          <div className="panel-card">
            <div className="panel-card-header">
              <h3 className="panel-title">Executive Forensic Incident Report</h3>
              <button
                type="button"
                className="btn btn-sm btn-primary"
                onClick={() => downloadTextFile(`sentinel_report_${activeCase.id.slice(0, 8)}.md`, reportText, 'text/markdown')}
              >
                <Download size={13} /> Download Report (.md)
              </button>
            </div>
            <MarkdownView content={reportText} />
          </div>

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
    </div>
  );
};
