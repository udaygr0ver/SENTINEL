import React, { useEffect, useState } from 'react';
import { Clock, FolderSearch, Play, Radio, RefreshCw, Send, Server, Trash2 } from 'lucide-react';
import { api } from '../api';
import type { BurstConfig, CaseDetail, ForensicArtifact, ScheduleJob } from '../types';
import { CodeBlock } from './MarkdownView';

interface LiveCollectorViewProps {
  llmModel: string;
  onCaseStarted: (caseId: string) => void;
  onLoadSnapshot: (snapshot: CaseDetail) => void;
}

export const LiveCollectorView: React.FC<LiveCollectorViewProps> = ({
  llmModel,
  onCaseStarted,
  onLoadSnapshot,
}) => {
  const [subTab, setSubTab] = useState<'scraper' | 'watch' | 'webhook' | 'schedules'>('scraper');

  // Host Scraper state
  const [incProc, setIncProc] = useState(true);
  const [incSock, setIncSock] = useState(true);
  const [incLogs, setIncLogs] = useState(true);
  const [incPersistence, setIncPersistence] = useState(true);
  const [runAi, setRunAi] = useState(false);
  const [logMinutes, setLogMinutes] = useState(15);
  const [scraping, setScraping] = useState(false);
  const [scrapeMsg, setScrapeMsg] = useState<string>('');
  const [scrapeErr, setScrapeErr] = useState<string>('');

  // Watch-folder state
  const [watchDir, setWatchDir] = useState('watch_drop');
  const [watchAi, setWatchAi] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [watchMsg, setWatchMsg] = useState<string>('');

  // Webhook feed & burst escalation state
  const [feedEvents, setFeedEvents] = useState<ForensicArtifact[]>([]);
  const [loadingFeed, setLoadingFeed] = useState(false);
  const [autoRefresh, setAutoRefresh] = useState(false);
  const [selectedLiveIdx, setSelectedLiveIdx] = useState<number[]>([]);
  const [webhookStatus, setWebhookStatus] = useState('');
  const [burstCfg, setBurstCfg] = useState<BurstConfig>({
    enabled: false,
    threshold: 3,
    window_minutes: 10,
    cooldown_minutes: 5,
    fast_mode: true,
    llm_model: llmModel,
  });
  const [burstMsg, setBurstMsg] = useState('');

  // Scheduled polling state
  const [schedules, setSchedules] = useState<ScheduleJob[]>([]);
  const [schedName, setSchedName] = useState('Watch-Drop Every 15m');
  const [schedType, setSchedType] = useState<'watch_folder' | 'host_scrape'>('watch_folder');
  const [schedInterval, setSchedInterval] = useState(15);
  const [schedDir, setSchedDir] = useState('watch_drop');
  const [schedAi, setSchedAi] = useState(true);
  const [schedWebhookUrl, setSchedWebhookUrl] = useState('');
  const [schedMsg, setSchedMsg] = useState('');

  const refreshFeed = async () => {
    setLoadingFeed(true);
    try {
      const res = await api.getTelemetryFeed(100);
      setFeedEvents(res.events);
    } finally {
      setLoadingFeed(false);
    }
  };

  const refreshSchedules = async () => {
    const res = await api.listSchedules();
    setSchedules(res.schedules);
  };

  useEffect(() => {
    if (subTab === 'webhook') {
      refreshFeed().catch(() => {});
      api.getBurstConfig().then(setBurstCfg).catch(() => {});
    } else if (subTab === 'schedules') {
      refreshSchedules().catch(() => {});
    }
  }, [subTab]);

  useEffect(() => {
    if (subTab !== 'webhook' || !autoRefresh) return;
    const t = window.setInterval(() => {
      refreshFeed().catch(() => {});
    }, 5000);
    return () => window.clearInterval(t);
  }, [subTab, autoRefresh]);

  const handleScrape = async () => {
    setScraping(true);
    setScrapeErr('');
    setScrapeMsg('');
    try {
      const res = await api.scrapeLiveHost({
        includeProcesses: incProc,
        includeSockets: incSock,
        includeLogs: incLogs,
        includePersistence: incPersistence,
        logMinutes,
        autoInvestigate: runAi,
        llmModel,
      });
      setScrapeMsg(
        `Collected ${res.artifacts_count} artifacts from ${res.hostname} (${res.os_platform}) — Processes: ${res.sources.processes} • Sockets: ${res.sources.network_sockets} • Auth Logs: ${res.sources.auth_security_logs} • Sigma Hits: ${res.sources.sigma_matches}`,
      );
      if (res.case_id) {
        onCaseStarted(res.case_id);
      } else {
        onLoadSnapshot({
          id: `live-${Date.now()}`,
          timestamp: res.collected_at,
          llm_model: llmModel,
          status: 'SNAPSHOT',
          artifacts: res.artifacts,
          threat_intel: {},
          endpoint_summary: 'Deterministic live host process & OS log capture (AI Correlation unchecked).',
          network_summary: 'Deterministic live network socket enumeration.',
          memory_summary: 'N/A for live host snapshot.',
          email_summary: 'N/A for live host snapshot.',
          timeline: `Live telemetry scraped from \`${res.hostname}\` (${res.os_platform}) at \`${res.collected_at}\`.`,
          report: `# Live Host Telemetry Snapshot (${res.hostname})\n\nCollected **${res.artifacts_count}** artifacts (${res.sources.processes} processes, ${res.sources.network_sockets} open sockets, ${res.sources.auth_security_logs} auth log entries, ${res.sources.sigma_matches} Sigma alerts).`,
          elapsed_label: 'Live Scrape',
        });
      }
    } catch (e) {
      setScrapeErr(e instanceof Error ? e.message : String(e));
    } finally {
      setScraping(false);
    }
  };

  const handleWatchScan = async () => {
    setScanning(true);
    setWatchMsg('');
    try {
      const res = await api.scanWatchFolder(watchDir, watchAi, llmModel);
      if (res.new_files.length === 0) {
        setWatchMsg(`No new unprocessed files found in "${res.watch_dir}".`);
      } else {
        setWatchMsg(
          `Ingested ${res.new_files.length} new file(s) -> ${res.artifacts_count} artifacts (${res.sigma_hits} Sigma hits).`,
        );
        if (res.case_id) {
          onCaseStarted(res.case_id);
        } else if (res.artifacts.length > 0) {
          onLoadSnapshot({
            id: `watch-${Date.now()}`,
            timestamp: res.scanned_at,
            llm_model: llmModel,
            status: 'SNAPSHOT',
            artifacts: res.artifacts,
            threat_intel: {},
            timeline: `SHA-256 deduplicated watch-folder ingestion from \`${res.watch_dir}\`.`,
            report: `# Watch-Folder Auto-Ingest\n\nIngested files: ${res.new_files.join(', ')}`,
            elapsed_label: 'Watch Scan',
          });
        }
      }
    } finally {
      setScanning(false);
    }
  };

  const handleSendSampleWebhook = async () => {
    setWebhookStatus('');
    const sample = {
      host: 'prod-web-01',
      user: 'root',
      source: 'sshd',
      message: 'Failed password for invalid user admin from 203.0.113.55 port 54321 ssh2',
    };
    const res = await api.sendWebhookEvent(sample, false, llmModel);
    setWebhookStatus(`Ingested ${res.ingested_events} event(s), Sigma alerts: ${res.sigma_alerts}`);
    await refreshFeed();
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div className="hero-header">
        <div>
          <h1 className="hero-h1">Automated Live Telemetry Collector</h1>
          <p className="hero-desc">
            Zero-upload autonomous ingestion via live host OS scraping, SHA-256 watch-folder polling, and SIEM/EDR webhook + RFC 3164/5424 Syslog UDP streams.
          </p>
        </div>
        <span className="status-pill online">AUTO-INGEST READY</span>
      </div>

      <div className="tabs-bar">
        <button type="button" className={`tab-btn ${subTab === 'scraper' ? 'active' : ''}`} onClick={() => setSubTab('scraper')}>
          <Server size={14} /> Live Host Scraper
        </button>
        <button type="button" className={`tab-btn ${subTab === 'watch' ? 'active' : ''}`} onClick={() => setSubTab('watch')}>
          <FolderSearch size={14} /> Watch-Folder Poller
        </button>
        <button type="button" className={`tab-btn ${subTab === 'webhook' ? 'active' : ''}`} onClick={() => setSubTab('webhook')}>
          <Radio size={14} /> Webhook &amp; Syslog Buffer
        </button>
        <button type="button" className={`tab-btn ${subTab === 'schedules' ? 'active' : ''}`} onClick={() => setSubTab('schedules')}>
          <Clock size={14} /> Scheduled Polls
        </button>
      </div>

      {subTab === 'scraper' && (
        <div className="panel-card">
          <div className="panel-card-header">
            <h3 className="panel-title">Cross-Platform OS Telemetry Scraper</h3>
          </div>
          <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', marginTop: 0 }}>
            Inspects live processes (<code>ps</code> / PowerShell), active sockets (<code>lsof</code> / <code>netstat</code>), and OS authentication logs inside the runtime environment. To stream telemetry from your physical workstation or external servers directly into SENTINEL, run the zero-dependency push forwarder below.
          </p>
          <CodeBlock
            lang="bash"
            code={`python3 scripts/sentinel_forwarder.py --target "${typeof window !== 'undefined' ? window.location.origin : 'http://sentinel.localhost:8501'}" --interval 15 --include-logs`}
          />

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '12px', margin: '14px 0' }}>
            <label style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '0.84rem', cursor: 'pointer' }}>
              <input type="checkbox" checked={incProc} onChange={(e) => setIncProc(e.target.checked)} />
              Running Processes
            </label>
            <label style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '0.84rem', cursor: 'pointer' }}>
              <input type="checkbox" checked={incSock} onChange={(e) => setIncSock(e.target.checked)} />
              Open Network Sockets
            </label>
            <label style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '0.84rem', cursor: 'pointer' }}>
              <input type="checkbox" checked={incLogs} onChange={(e) => setIncLogs(e.target.checked)} />
              OS Auth / Security Logs
            </label>
            <label style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '0.84rem', cursor: 'pointer' }}>
              <input type="checkbox" checked={incPersistence} onChange={(e) => setIncPersistence(e.target.checked)} />
              Persistence (Cron / LaunchAgents)
            </label>
            <label style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '0.84rem', cursor: 'pointer' }}>
              <input type="checkbox" checked={runAi} onChange={(e) => setRunAi(e.target.checked)} />
              Trigger Full Ollama AI Pipeline
            </label>
          </div>

          <div style={{ marginBottom: '14px' }}>
            <label style={{ display: 'block', fontSize: '0.8rem', color: 'var(--text-secondary)', marginBottom: '5px' }}>
              Auth Log Lookback Window: <strong className="mono">{logMinutes} minutes</strong>
            </label>
            <input
              type="range"
              min={5}
              max={120}
              step={5}
              value={logMinutes}
              onChange={(e) => setLogMinutes(Number(e.target.value))}
              style={{ width: '100%', accentColor: '#10b981' }}
            />
          </div>

          <button type="button" className="btn btn-primary" disabled={scraping} onClick={handleScrape}>
            <Server size={15} />
            {scraping ? 'Scraping Live Host...' : 'Scrape Live Host Now'}
          </button>

          {scrapeMsg && (
            <div style={{ marginTop: '12px', padding: '10px 12px', borderRadius: '8px', background: 'rgba(16, 185, 129, 0.1)', border: '1px solid rgba(16, 185, 129, 0.35)', color: '#6ee7b7', fontSize: '0.84rem' }}>
              {scrapeMsg}
            </div>
          )}
          {scrapeErr && (
            <div style={{ marginTop: '12px', padding: '10px 12px', borderRadius: '8px', background: 'rgba(244, 63, 94, 0.12)', border: '1px solid rgba(244, 63, 94, 0.35)', color: '#fda4af', fontSize: '0.84rem' }}>
              {scrapeErr}
            </div>
          )}
        </div>
      )}

      {subTab === 'watch' && (
        <div className="panel-card">
          <div className="panel-card-header">
            <h3 className="panel-title">SHA-256 Deduplicated Watch-Folder Poller</h3>
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr auto', gap: '12px', alignItems: 'end', marginBottom: '12px' }}>
            <div>
              <label style={{ display: 'block', fontSize: '0.78rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Watch Directory Path</label>
              <input className="input mono" value={watchDir} onChange={(e) => setWatchDir(e.target.value)} />
            </div>
            <label style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '0.84rem', paddingBottom: '7px' }}>
              <input type="checkbox" checked={watchAi} onChange={(e) => setWatchAi(e.target.checked)} />
              Auto-Trigger Full AI Case
            </label>
          </div>
          <button type="button" className="btn btn-primary" disabled={scanning} onClick={handleWatchScan}>
            <FolderSearch size={15} />
            {scanning ? 'Scanning Directory...' : 'Scan Watch Folder Now'}
          </button>
          {watchMsg && (
            <div style={{ marginTop: '12px', padding: '10px 12px', borderRadius: '8px', background: 'rgba(56, 189, 248, 0.1)', border: '1px solid rgba(56, 189, 248, 0.3)', color: '#bae6fd', fontSize: '0.84rem' }}>
              {watchMsg}
            </div>
          )}
          <div style={{ marginTop: '14px' }}>
            <div style={{ fontSize: '0.78rem', color: 'var(--text-secondary)' }}>Continuous Daemon CLI Command:</div>
            <CodeBlock lang="bash" code="python -m src.collectors.watch_folder --dir watch_drop --interval 10 --auto-investigate" />
          </div>
        </div>
      )}

      {subTab === 'webhook' && (
        <div className="panel-card" style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
          <div className="panel-card-header" style={{ flexWrap: 'wrap' }}>
            <h3 className="panel-title">Persistent Webhook &amp; Syslog Buffer ({feedEvents.length})</h3>
            <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', alignItems: 'center' }}>
              <label style={{ display: 'inline-flex', alignItems: 'center', gap: '5px', fontSize: '0.78rem', cursor: 'pointer' }}>
                <input type="checkbox" checked={autoRefresh} onChange={(e) => setAutoRefresh(e.target.checked)} />
                Auto-Refresh (5s)
              </label>
              <button
                type="button"
                className="btn btn-sm"
                disabled={selectedLiveIdx.length === 0}
                onClick={async () => {
                  const chosen = selectedLiveIdx.map((idx) => feedEvents[idx]).filter(Boolean);
                  if (!chosen.length) return;
                  const res = await api.escalateLiveEvents(chosen, true, llmModel);
                  onCaseStarted(res.case_id);
                }}
              >
                Investigate Selected ({selectedLiveIdx.length})
              </button>
              <button type="button" className="btn btn-sm btn-primary" onClick={handleSendSampleWebhook}>
                <Send size={13} /> Test Sample SSH Webhook
              </button>
              <button type="button" className="btn btn-sm" onClick={refreshFeed} disabled={loadingFeed} aria-label="Refresh Telemetry Buffer">
                <RefreshCw size={13} /> Refresh
              </button>
              <button
                type="button"
                className="btn btn-sm btn-danger"
                onClick={async () => {
                  await api.clearTelemetryFeed();
                  setFeedEvents([]);
                  setSelectedLiveIdx([]);
                }}
              >
                <Trash2 size={13} /> Clear Buffer
              </button>
            </div>
          </div>

          <div style={{ padding: '10px 12px', borderRadius: '8px', background: '#070b14', border: '1px solid var(--border-subtle)', display: 'flex', flexWrap: 'wrap', gap: '10px', alignItems: 'center' }}>
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', fontSize: '0.8rem', fontWeight: 600, cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={burstCfg.enabled}
                onChange={(e) => setBurstCfg({ ...burstCfg, enabled: e.target.checked })}
              />
              Burst Auto-Escalation
            </label>
            <label style={{ fontSize: '0.76rem', color: 'var(--text-secondary)' }}>
              Alert Threshold:
              <input
                type="number"
                className="input mono"
                aria-label="Burst Alert Threshold"
                style={{ width: '64px', marginLeft: '6px', padding: '3px 6px' }}
                min={1}
                max={100}
                value={burstCfg.threshold}
                onChange={(e) => setBurstCfg({ ...burstCfg, threshold: Number(e.target.value) })}
              />
            </label>
            <label style={{ fontSize: '0.76rem', color: 'var(--text-secondary)' }}>
              Window (m):
              <input
                type="number"
                className="input mono"
                aria-label="Burst Window Minutes"
                style={{ width: '64px', marginLeft: '6px', padding: '3px 6px' }}
                min={1}
                max={1440}
                value={burstCfg.window_minutes}
                onChange={(e) => setBurstCfg({ ...burstCfg, window_minutes: Number(e.target.value) })}
              />
            </label>
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: '5px', fontSize: '0.76rem', cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={burstCfg.fast_mode}
                onChange={(e) => setBurstCfg({ ...burstCfg, fast_mode: e.target.checked })}
              />
              Fast 0-LLM Case
            </label>
            <button
              type="button"
              className="btn btn-sm"
              onClick={async () => {
                const saved = await api.updateBurstConfig({ ...burstCfg, llm_model: llmModel });
                setBurstCfg(saved);
                setBurstMsg(`Burst escalation ${saved.enabled ? `enabled (>=${saved.threshold} alerts / ${saved.window_minutes}m)` : 'disabled'}.`);
              }}
            >
              Save Burst Rule
            </button>
            {burstMsg && <span style={{ color: '#6ee7b7', fontSize: '0.78rem' }}>{burstMsg}</span>}
          </div>

          {webhookStatus && (
            <div style={{ marginBottom: '4px', padding: '8px 10px', borderRadius: '6px', background: 'rgba(16, 185, 129, 0.1)', color: '#6ee7b7', fontSize: '0.82rem' }}>
              {webhookStatus}
            </div>
          )}

          <CodeBlock
            lang="bash"
            code={`curl -X POST "${typeof window !== 'undefined' ? window.location.origin : 'http://sentinel:8501'}/api/v1/ingest/webhook?auto_investigate=false" \\\n  -H "Content-Type: application/json" \\\n  -d '{"host":"prod-web-01","user":"root","source":"sshd","message":"Failed password for invalid user admin from 203.0.113.55"}'`}
          />

          {feedEvents.length > 0 ? (
            <div style={{ overflowX: 'auto', maxHeight: '340px' }}>
              <table className="data-table">
                <thead>
                  <tr>
                    <th style={{ width: '32px' }}>Sel</th>
                    <th>UTC Timestamp</th>
                    <th>Source</th>
                    <th>Host</th>
                    <th>User</th>
                    <th>IOC</th>
                    <th>Details</th>
                  </tr>
                </thead>
                <tbody>
                  {feedEvents.map((ev, i) => {
                    const checked = selectedLiveIdx.includes(i);
                    return (
                    <tr key={i}>
                      <td>
                        <input
                          type="checkbox"
                          aria-label={`Select live event ${i}`}
                          checked={checked}
                          onChange={(e) =>
                            setSelectedLiveIdx((prev) =>
                              e.target.checked ? [...prev, i] : prev.filter((x) => x !== i),
                            )
                          }
                        />
                      </td>
                      <td className="mono">{ev.timestamp}</td>
                      <td><span className="chip">{ev.source_type}</span></td>
                      <td className="mono">{ev.host || '—'}</td>
                      <td className="mono">{ev.user || '—'}</td>
                      <td>{ev.ioc_detected ? <span className="chip chip-ioc">{ev.ioc_detected}</span> : '—'}</td>
                      <td>{ev.details}</td>
                    </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : (
            <p style={{ color: 'var(--text-muted)', fontSize: '0.84rem' }}>
              Buffer empty. Click "Test Sample SSH Webhook" or POST JSON telemetry to <code>/api/v1/ingest/webhook</code>.
            </p>
          )}
        </div>
      )}

      {subTab === 'schedules' && (
        <div className="panel-card" style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
          <div className="panel-card-header">
            <h3 className="panel-title">
              <Clock size={16} color="#38bdf8" />
              Automated Scheduled Polls ({schedules.length})
            </h3>
            <button type="button" className="btn btn-sm" onClick={() => refreshSchedules().catch(() => {})}>
              <RefreshCw size={12} /> Refresh
            </button>
          </div>

          <form
            onSubmit={async (e) => {
              e.preventDefault();
              setSchedMsg('');
              await api.createSchedule({
                name: schedName,
                target_type: schedType,
                interval_minutes: schedInterval,
                watch_dir: schedDir,
                auto_investigate: schedAi,
                llm_model: llmModel,
                webhook_url: schedWebhookUrl.trim() || undefined,
                webhook_format: 'slack',
              });
              setSchedMsg(`Created schedule "${schedName}" (every ${schedInterval}m).`);
              await refreshSchedules();
            }}
            style={{ display: 'grid', gridTemplateColumns: '1.2fr 1fr 100px 1fr 1.2fr auto', gap: '10px', alignItems: 'end' }}
          >
            <div>
              <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Schedule Name</label>
              <input className="input" required value={schedName} onChange={(e) => setSchedName(e.target.value)} />
            </div>
            <div>
              <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Collector Target</label>
              <select className="select" value={schedType} onChange={(e) => setSchedType(e.target.value as 'watch_folder' | 'host_scrape')}>
                <option value="watch_folder">Watch Folder</option>
                <option value="host_scrape">Live Host Scrape</option>
              </select>
            </div>
            <div>
              <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Interval (m)</label>
              <input className="input mono" type="number" min={1} max={1440} value={schedInterval} onChange={(e) => setSchedInterval(Number(e.target.value))} />
            </div>
            <div>
              <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Watch Directory / Options</label>
              <input className="input mono" disabled={schedType !== 'watch_folder'} value={schedDir} onChange={(e) => setSchedDir(e.target.value)} />
            </div>
            <div>
              <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Alert Webhook URL (Optional)</label>
              <input className="input mono" placeholder="https://hooks.slack.com/..." value={schedWebhookUrl} onChange={(e) => setSchedWebhookUrl(e.target.value)} />
            </div>
            <button type="submit" className="btn btn-primary">
              Add Schedule
            </button>
          </form>

          <label style={{ display: 'inline-flex', alignItems: 'center', gap: '7px', fontSize: '0.82rem', cursor: 'pointer' }}>
            <input type="checkbox" checked={schedAi} onChange={(e) => setSchedAi(e.target.checked)} />
            Auto-create LangGraph AI investigation when Sigma alerts are detected
          </label>

          {schedMsg && (
            <div style={{ padding: '8px 10px', borderRadius: '6px', background: 'rgba(16, 185, 129, 0.1)', color: '#6ee7b7', fontSize: '0.82rem' }}>
              {schedMsg}
            </div>
          )}

          {schedules.length > 0 && (
            <div style={{ overflowX: 'auto' }}>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Target</th>
                    <th>Interval</th>
                    <th>Last Run</th>
                    <th>Last Status</th>
                    <th style={{ textAlign: 'right' }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {schedules.map((s) => (
                    <tr key={s.id}>
                      <td style={{ fontWeight: 600 }}>
                        {s.name}{' '}
                        <span className={`status-pill ${s.enabled ? 'online' : 'warn'}`} style={{ marginLeft: '6px' }}>
                          {s.enabled ? 'ACTIVE' : 'PAUSED'}
                        </span>
                      </td>
                      <td className="mono">{s.target_type}</td>
                      <td className="mono">{s.interval_minutes}m</td>
                      <td className="mono">{s.last_run_at || 'Never'}</td>
                      <td>{s.last_status || 'PENDING'}</td>
                      <td style={{ textAlign: 'right' }}>
                        <div style={{ display: 'inline-flex', gap: '6px' }}>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={async () => {
                              await api.updateSchedule(s.id, { enabled: !s.enabled });
                              setSchedMsg(`Schedule "${s.name}" ${!s.enabled ? 'resumed' : 'paused'}.`);
                              await refreshSchedules();
                            }}
                          >
                            {s.enabled ? 'Pause' : 'Resume'}
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm btn-primary"
                            onClick={async () => {
                              const r = await api.runScheduleNow(s.id);
                              setSchedMsg(`Executed: ${r.last_status}`);
                              await refreshSchedules();
                              if (r.case_id) onCaseStarted(r.case_id);
                            }}
                          >
                            <Play size={11} /> Run
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm btn-danger"
                            onClick={async () => {
                              await api.deleteSchedule(s.id);
                              await refreshSchedules();
                            }}
                          >
                            <Trash2 size={11} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
