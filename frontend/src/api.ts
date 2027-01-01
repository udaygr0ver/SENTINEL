import type {
  AllowlistEntry,
  AuditLogEntry,
  BenchmarkReport,
  BurstConfig,
  CaseAskResponse,
  CaseDetail,
  CaseDiffReport,
  CaseProgress,
  CaseSummary,
  CasesAnalyticsResponse,
  CloudCollectPayload,
  CloudCollectResponse,
  CloudSSOPollResponse,
  CloudSSOStartResponse,
  CloudSSOStatus,
  CustomRuleItem,
  CustomRuleTestResult,
  EmulationReport,
  ForensicArtifact,
  IocSearchResponse,
  KBSearchResponse,
  KBStats,
  LiveScrapeResponse,
  OfflineFeedSummary,
  SSHBatchCollectPayload,
  SSHCollectPayload,
  SSHCollectResponse,
  ScheduleJob,
  SoarDispatchResponse,
  SystemStatus,
  WatchScanResponse,
  WinRMCollectPayload,
  WorkerJobEntry,
} from './types';

const AUTH_STORAGE_KEY = 'sentinel_api_token';

export function getAuthToken(): string {
  try {
    return window.sessionStorage.getItem(AUTH_STORAGE_KEY) || '';
  } catch {
    return '';
  }
}

export function setAuthToken(token: string): void {
  try {
    if (token.trim()) window.sessionStorage.setItem(AUTH_STORAGE_KEY, token.trim());
    else window.sessionStorage.removeItem(AUTH_STORAGE_KEY);
  } catch {
    // ignore storage errors
  }
}

function authHeaders(extra?: HeadersInit): Headers {
  const h = new Headers(extra);
  const tok = getAuthToken();
  if (tok && !h.has('X-API-Key')) {
    h.set('X-API-Key', tok);
  }
  return h;
}

async function jsonFetch<T>(url: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(url, { ...init, headers: authHeaders(init?.headers) });
  if (!resp.ok) {
    const text = await resp.text().catch(() => '');
    throw new Error(`${resp.status} ${resp.statusText}${text ? `: ${text}` : ''}`);
  }
  return resp.json() as Promise<T>;
}

export const api = {
  getSystemStatus: () => jsonFetch<SystemStatus>('/api/v1/system/status'),
  listCases: () => jsonFetch<CaseSummary[]>('/api/v1/cases'),
  getCase: (caseId: string) => jsonFetch<CaseDetail>(`/api/v1/cases/${encodeURIComponent(caseId)}`),
  getCaseStatus: (caseId: string) => jsonFetch<CaseProgress>(`/api/v1/cases/${encodeURIComponent(caseId)}/status`),
  deleteCase: (caseId: string) =>
    jsonFetch<{ status: string; case_id: string }>(`/api/v1/cases/${encodeURIComponent(caseId)}`, {
      method: 'DELETE',
    }),
  cleanupStaleCases: () =>
    jsonFetch<{ status: string; updated: number }>('/api/v1/cases/cleanup', { method: 'POST' }),
  applyRetention: (days: number, dryRun = true) =>
    jsonFetch<{
      retention_days: number;
      cutoff_iso: string | null;
      dry_run: boolean;
      deleted_count: number;
      candidate_ids: string[];
    }>(`/api/v1/cases/retention?days=${encodeURIComponent(days)}&dry_run=${dryRun}`, { method: 'POST' }),
  diffCases: (baseId: string, targetId: string) =>
    jsonFetch<CaseDiffReport>(
      `/api/v1/cases/diff?base=${encodeURIComponent(baseId)}&target=${encodeURIComponent(targetId)}`,
    ),
  streamCaseProgress: (
    caseId: string,
    onProgress: (p: CaseProgress) => void,
    onDone: () => void,
    signal: AbortSignal,
  ) => {
    fetch(`/api/v1/cases/${encodeURIComponent(caseId)}/stream`, { headers: authHeaders(), signal })
      .then(async (resp) => {
        if (!resp.ok || !resp.body) {
          onDone();
          return;
        }
        const reader = resp.body.getReader();
        const decoder = new TextDecoder();
        let buffer = '';
        while (!signal.aborted) {
          const { value, done } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const frames = buffer.split('\n\n');
          buffer = frames.pop() || '';
          for (const frame of frames) {
            const line = frame.split('\n').find((l) => l.startsWith('data: '));
            if (!line) continue;
            try {
              onProgress(JSON.parse(line.slice(6)) as CaseProgress);
            } catch {
              // ignore malformed SSE chunk
            }
          }
        }
        onDone();
      })
      .catch(() => {
        if (!signal.aborted) onDone();
      });
  },

  analyzeFiles: async (files: File[], llmModel: string, vtKey: string, abuseKey: string, fastMode = false) => {
    const form = new FormData();
    files.forEach((f) => form.append('files', f));
    form.append('llm_model', llmModel);
    form.append('vt_key', vtKey);
    form.append('abuse_key', abuseKey);
    form.append('fast_mode', String(fastMode));
    return jsonFetch<{ status: string; case_id: string }>('/api/v1/analyze', {
      method: 'POST',
      body: form,
    });
  },

  runBundledDemo: (llmModel: string, fastMode = false) =>
    jsonFetch<{ status: string; case_id: string; files: string[] }>(
      `/api/v1/demo?llm_model=${encodeURIComponent(llmModel)}&fast_mode=${fastMode}`,
      { method: 'POST' },
    ),

  updateCaseTriage: (
    caseId: string,
    payload: { notes?: string; ioc_verdicts?: Record<string, string> },
  ) =>
    jsonFetch<{ case_id: string; notes: string; ioc_verdicts: Record<string, string> }>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/triage`,
      {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      },
    ),

  downloadCustodyZip: (caseId: string, redacted = false): Promise<void> =>
    downloadAuthedFile(
      `/api/v1/cases/${encodeURIComponent(caseId)}/export-zip?redacted=${redacted}`,
      `sentinel_custody_${caseId.slice(0, 8)}${redacted ? '_redacted' : ''}.zip`,
      'Custody ZIP export',
    ),

  downloadCaseSarif: (caseId: string): Promise<void> =>
    downloadAuthedFile(
      `/api/v1/cases/${encodeURIComponent(caseId)}/sarif`,
      `sentinel_${caseId.slice(0, 8)}.sarif`,
      'SARIF export',
    ),

  downloadAttackLayer: (caseId: string): Promise<void> =>
    downloadAuthedFile(
      `/api/v1/cases/${encodeURIComponent(caseId)}/attack-layer`,
      `sentinel_attack_layer_${caseId.slice(0, 8)}.json`,
      'ATT&CK Navigator layer export',
    ),

  getCasesAnalytics: () => jsonFetch<CasesAnalyticsResponse>('/api/v1/cases/analytics'),

  exportGovernanceBundle: (): Promise<void> =>
    downloadAuthedFile('/api/v1/governance/export', 'sentinel_governance_bundle.json', 'Governance bundle export'),

  importGovernanceBundle: (bundle: unknown) =>
    jsonFetch<{ status: string; rules_imported: number; allowlist_imported: number }>('/api/v1/governance/import', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(bundle),
    }),

  searchIocs: (query: string, limit = 50) =>
    jsonFetch<IocSearchResponse>(`/api/v1/iocs/search?q=${encodeURIComponent(query)}&limit=${limit}`),

  reanalyzeCase: (caseId: string, llmModel?: string, vtKey = '', abuseKey = '') =>
    jsonFetch<{ status: string; case_id: string; source_case_id: string; llm_model: string }>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/reanalyze`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ llm_model: llmModel, vt_key: vtKey, abuse_key: abuseKey }),
      },
    ),

  resumeCase: (caseId: string, llmModel?: string, vtKey = '', abuseKey = '') =>
    jsonFetch<{ status: string; case_id: string; skipped_nodes: string[]; llm_model: string }>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/resume`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ llm_model: llmModel, vt_key: vtKey, abuse_key: abuseKey }),
      },
    ),

  enrichCase: (caseId: string, vtKey = '', abuseKey = '') =>
    jsonFetch<{ case_id: string; enriched_count: number; threat_intel: Record<string, unknown> }>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/enrich`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ vt_key: vtKey, abuse_key: abuseKey }),
      },
    ),

  getKbStatus: () => jsonFetch<KBStats>('/api/v1/kb/status'),

  searchKb: (q: string, category = '', topK = 5) =>
    jsonFetch<KBSearchResponse>(
      `/api/v1/kb/search?q=${encodeURIComponent(q)}&category=${encodeURIComponent(category)}&top_k=${topK}`,
    ),

  ingestKbBundle: async (file: File) => {
    const fd = new FormData();
    fd.append('file', file);
    const resp = await fetch('/api/v1/kb/ingest', { method: 'POST', headers: authHeaders(), body: fd });
    if (!resp.ok) throw new Error(await resp.text());
    return resp.json() as Promise<{ status: string; indexed_count: number; stats: KBStats }>;
  },

  scrapeLiveHost: (params: {
    includeProcesses: boolean;
    includeSockets: boolean;
    includeLogs: boolean;
    includePersistence?: boolean;
    logMinutes: number;
    autoInvestigate: boolean;
    llmModel: string;
  }) => {
    const q = new URLSearchParams({
      include_processes: String(params.includeProcesses),
      include_sockets: String(params.includeSockets),
      include_logs: String(params.includeLogs),
      include_persistence: String(Boolean(params.includePersistence)),
      log_minutes: String(params.logMinutes),
      auto_investigate: String(params.autoInvestigate),
      llm_model: params.llmModel,
    });
    return jsonFetch<LiveScrapeResponse>(`/api/v1/live/scrape?${q.toString()}`, { method: 'POST' });
  },

  scanWatchFolder: (watchDir: string, autoInvestigate: boolean, llmModel: string) => {
    const q = new URLSearchParams({
      watch_dir: watchDir,
      auto_investigate: String(autoInvestigate),
      llm_model: llmModel,
    });
    return jsonFetch<WatchScanResponse>(`/api/v1/live/watch-scan?${q.toString()}`, { method: 'POST' });
  },

  getTelemetryFeed: (limit = 100) =>
    jsonFetch<{ count: number; events: ForensicArtifact[] }>(`/api/v1/live/telemetry?limit=${limit}`),

  clearTelemetryFeed: () =>
    jsonFetch<{ status: string; count: number }>('/api/v1/live/telemetry', { method: 'DELETE' }),

  getBurstConfig: () => jsonFetch<BurstConfig>('/api/v1/live/escalation'),
  updateBurstConfig: (cfg: BurstConfig) =>
    jsonFetch<BurstConfig>('/api/v1/live/escalation', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(cfg),
    }),
  escalateLiveEvents: (artifacts: ForensicArtifact[], fastMode = true, llmModel = 'qwen3.5:9b') =>
    jsonFetch<{ status: string; case_id: string; artifacts_count: number }>('/api/v1/live/escalate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ artifacts, fast_mode: fastMode, llm_model: llmModel }),
    }),

  listSchedules: () => jsonFetch<{ schedules: ScheduleJob[] }>('/api/v1/schedules'),

  createSchedule: (payload: {
    name: string;
    target_type: 'watch_folder' | 'host_scrape';
    interval_minutes: number;
    watch_dir?: string;
    auto_investigate: boolean;
    llm_model: string;
    webhook_url?: string;
    webhook_format?: string;
  }) =>
    jsonFetch<ScheduleJob>('/api/v1/schedules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),

  updateSchedule: (
    scheduleId: string,
    payload: { enabled?: boolean; webhook_url?: string; webhook_format?: string; allow_internal?: boolean },
  ) =>
    jsonFetch<ScheduleJob>(`/api/v1/schedules/${encodeURIComponent(scheduleId)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),

  deleteSchedule: (scheduleId: string) =>
    jsonFetch<{ status: string }>(`/api/v1/schedules/${encodeURIComponent(scheduleId)}`, { method: 'DELETE' }),

  runScheduleNow: (scheduleId: string) =>
    jsonFetch<{ schedule_id: string; last_status: string; sigma_hits: number; case_id?: string | null }>(
      `/api/v1/schedules/${encodeURIComponent(scheduleId)}/run`,
      { method: 'POST' },
    ),

  sendWebhookEvent: (payload: unknown, autoInvestigate = false, llmModel = 'qwen3.5:9b') =>
    jsonFetch<{ ingested_events: number; sigma_alerts: number; case_id: string | null }>(
      `/api/v1/ingest/webhook?auto_investigate=${autoInvestigate}&llm_model=${encodeURIComponent(llmModel)}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      },
    ),

  runBenchmark: (useRag: boolean) =>
    jsonFetch<BenchmarkReport>(`/api/v1/benchmark?use_rag=${useRag}`),

  runEmulation: () => jsonFetch<EmulationReport>('/api/v1/emulation'),

  collectRemoteSsh: (payload: SSHCollectPayload) =>
    jsonFetch<SSHCollectResponse>('/api/v1/collect/ssh', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),

  collectRemoteSshBatch: (payload: SSHBatchCollectPayload) =>
    jsonFetch<SSHCollectResponse>('/api/v1/collect/ssh/batch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),

  collectRemoteSshWithKeyFile: (payload: {
    host: string;
    username: string;
    port: number;
    keyFile: File;
    keyPassphrase?: string;
    includeProcesses: boolean;
    includeSockets: boolean;
    includeLogs: boolean;
    includePersistence?: boolean;
    logMinutes: number;
    customLogPath?: string;
    expectedHostFingerprint?: string;
    strictHostKey?: boolean;
    autoInvestigate: boolean;
    llmModel: string;
  }) => {
    const form = new FormData();
    form.append('key_file', payload.keyFile);
    form.append('host', payload.host);
    form.append('username', payload.username);
    form.append('port', String(payload.port));
    if (payload.keyPassphrase) form.append('key_passphrase', payload.keyPassphrase);
    form.append('include_processes', String(payload.includeProcesses));
    form.append('include_sockets', String(payload.includeSockets));
    form.append('include_logs', String(payload.includeLogs));
    form.append('include_persistence', String(Boolean(payload.includePersistence)));
    form.append('log_minutes', String(payload.logMinutes));
    if (payload.customLogPath) form.append('custom_log_path', payload.customLogPath);
    if (payload.expectedHostFingerprint) form.append('expected_host_fingerprint', payload.expectedHostFingerprint);
    form.append('strict_host_key', String(Boolean(payload.strictHostKey)));
    form.append('auto_investigate', String(payload.autoInvestigate));
    form.append('llm_model', payload.llmModel);
    return jsonFetch<SSHCollectResponse>('/api/v1/collect/ssh/upload', {
      method: 'POST',
      body: form,
    });
  },

  collectRemoteWinrm: (payload: WinRMCollectPayload) =>
    jsonFetch<SSHCollectResponse>('/api/v1/collect/winrm', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),

  getCloudSsoStatus: () => jsonFetch<CloudSSOStatus>('/api/v1/collect/cloud/sso/status'),

  startCloudSso: (payload: {
    provider: string;
    aws_sso_start_url?: string;
    aws_sso_region?: string;
    azure_tenant_id?: string;
    gcp_oauth_client_id?: string;
    gcp_oauth_client_secret?: string;
  }) =>
    jsonFetch<CloudSSOStartResponse>('/api/v1/collect/cloud/sso/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),

  pollCloudSso: (flowId: string) =>
    jsonFetch<CloudSSOPollResponse>(`/api/v1/collect/cloud/sso/poll/${encodeURIComponent(flowId)}`, {
      method: 'POST',
    }),

  collectCloudLogs: (payload: CloudCollectPayload) =>
    jsonFetch<CloudCollectResponse>('/api/v1/collect/cloud', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),

  askCaseCopilot: (
    caseId: string,
    question: string,
    llmModel?: string,
    snapshotContext?: CaseDetail,
    history?: CaseAskResponse[],
  ) =>
    jsonFetch<CaseAskResponse>(`/api/v1/cases/${encodeURIComponent(caseId)}/ask`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        question,
        llm_model: llmModel,
        history,
        snapshot_context: caseId.startsWith('live-') ? snapshotContext : undefined,
      }),
    }),

  dispatchSoarAction: (
    caseId: string,
    payload: {
      action_type: 'ticket_webhook' | 'containment_preview' | 'remote_ssh_contain';
      target_url?: string;
      command?: string;
      payload_format?: string;
      allow_internal?: boolean;
      dry_run: boolean;
      confirmed: boolean;
      snapshot_context?: CaseDetail;
      ssh_host?: string;
      ssh_username?: string;
      ssh_port?: number;
      ssh_password?: string;
      ssh_private_key_pem?: string;
      ssh_expected_fingerprint?: string;
      ssh_strict_host_key?: boolean;
    },
  ) =>
    jsonFetch<SoarDispatchResponse>(`/api/v1/cases/${encodeURIComponent(caseId)}/dispatch`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ...payload,
        snapshot_context: caseId.startsWith('live-') ? payload.snapshot_context : undefined,
      }),
    }),

  listAuditLogs: (limit = 50) => jsonFetch<{ events: AuditLogEntry[] }>(`/api/v1/audit?limit=${limit}`),

  listWorkerJobs: (limit = 30) =>
    jsonFetch<{ jobs: WorkerJobEntry[]; worker_mode: string }>(`/api/v1/jobs?limit=${limit}`),

  listAllowlist: () => jsonFetch<{ entries: AllowlistEntry[] }>('/api/v1/allowlist'),
  addAllowlistEntry: (pattern: string, kind = 'auto', note = '') =>
    jsonFetch<AllowlistEntry>('/api/v1/allowlist', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pattern, kind, note }),
    }),
  deleteAllowlistEntry: (id: string) =>
    jsonFetch<{ status: string }>(`/api/v1/allowlist/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  listOfflineFeeds: () => jsonFetch<{ feeds: OfflineFeedSummary[] }>('/api/v1/intel/feeds'),
  importOfflineFeed: (feed_name: string, content: string, fmt = 'auto') =>
    jsonFetch<{ feed_name: string; imported: number }>('/api/v1/intel/feeds', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ feed_name, content, fmt }),
    }),
  deleteOfflineFeed: (feedName: string) =>
    jsonFetch<{ status: string }>(`/api/v1/intel/feeds/${encodeURIComponent(feedName)}`, { method: 'DELETE' }),

  listCustomRules: () => jsonFetch<{ rules: CustomRuleItem[] }>('/api/v1/rules/custom'),
  saveCustomRule: (rule_type: 'sigma' | 'yara', filename: string, content: string) =>
    jsonFetch<{ status: string; filename: string }>('/api/v1/rules/custom', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ rule_type, filename, content }),
    }),
  deleteCustomRule: (ruleType: 'sigma' | 'yara', filename: string) =>
    jsonFetch<{ status: string }>(
      `/api/v1/rules/custom/${encodeURIComponent(ruleType)}/${encodeURIComponent(filename)}`,
      { method: 'DELETE' },
    ),
  testCustomRule: (rule_type: 'sigma' | 'yara', content: string, sample_text: string, case_id?: string) =>
    jsonFetch<CustomRuleTestResult>('/api/v1/rules/test', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ rule_type, content, sample_text, case_id }),
    }),
  synthesizeSigmaRule: (payload: {
    indicator: string;
    source_type?: string;
    details?: string;
    title?: string;
    mitre_id?: string;
    save?: boolean;
  }) =>
    jsonFetch<{ filename: string; rule_type: 'sigma'; content: string; saved: boolean }>('/api/v1/rules/synthesize', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),

  fetchCaseStix: async (caseId: string): Promise<string> => {
    const resp = await fetch(`/api/v1/cases/${encodeURIComponent(caseId)}/stix`, { headers: authHeaders() });
    if (!resp.ok) throw new Error(`Failed STIX export (${resp.status})`);
    return resp.text();
  },

  fetchAdHocStix: async (artifacts: ForensicArtifact[], report: string): Promise<string> => {
    const resp = await fetch('/api/v1/stix', {
      method: 'POST',
      headers: authHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ artifacts, report }),
    });
    if (!resp.ok) throw new Error(`Failed STIX export (${resp.status})`);
    return resp.text();
  },
};

export function extractTtps(artifacts: ForensicArtifact[], extraTexts: string[] = []): string[] {
  const found = new Set<string>();
  const rx = /T\d{4}(?:\.\d{3})?/g;
  for (const a of artifacts) {
    if (a.details.includes('MITRE:') || a.source_type === 'SIGMA_MATCH' || a.source_type === 'YARA_MATCH' || a.source_type.startsWith('EVTX_')) {
      const matches = a.details.match(rx);
      matches?.forEach((m) => found.add(m));
    }
  }
  for (const txt of extraTexts) {
    const matches = (txt || '').match(rx);
    matches?.forEach((m) => found.add(m));
  }
  return Array.from(found).sort();
}

export function artifactsToCsv(artifacts: ForensicArtifact[]): string {
  const esc = (v: unknown) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const header = ['timestamp', 'source_type', 'host', 'user', 'ioc_detected', 'details'].join(',');
  const rows = artifacts.map((a) =>
    [a.timestamp, a.source_type, a.host || '', a.user || '', a.ioc_detected || '', a.details].map(esc).join(','),
  );
  return [header, ...rows].join('\n');
}

export function artifactsToJsonl(artifacts: ForensicArtifact[]): string {
  return artifacts.map((a) => JSON.stringify(a)).join('\n');
}

export function downloadTextFile(filename: string, content: string, mime = 'text/plain'): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

async function downloadAuthedFile(url: string, filename: string, label: string): Promise<void> {
  const resp = await fetch(url, { headers: authHeaders() });
  if (!resp.ok) throw new Error(`${label} failed (${resp.status})`);
  const blob = await resp.blob();
  const objUrl = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = objUrl;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(objUrl);
}
