export interface ForensicArtifact {
  timestamp: string;
  source_type: string;
  host?: string | null;
  user?: string | null;
  details: string;
  ioc_detected?: string | null;
}

export interface CaseSummary {
  id: string;
  timestamp: string;
  status: string;
  llm_model: string;
  severity?: string;
  severity_score?: number;
}

export interface ThreatIntelEntry {
  offline_feeds?: Array<{
    indicator: string;
    feed_name: string;
    threat_type?: string;
    confidence?: number;
  }> | null;
  virustotal?: {
    malicious?: number;
    suspicious?: number;
    harmless?: number;
    link?: string;
    cached?: boolean;
    error?: string;
  };
  abuseipdb?: {
    confidence_score?: number;
    total_reports?: number;
    link?: string;
    cached?: boolean;
    error?: string;
  };
}

export interface CaseDetail {
  id: string;
  timestamp: string;
  llm_model: string;
  status: string;
  severity?: string;
  severity_score?: number;
  notes?: string;
  ioc_verdicts?: Record<string, string>;
  copilot_history?: CaseAskResponse[];
  endpoint_summary?: string | null;
  network_summary?: string | null;
  memory_summary?: string | null;
  email_summary?: string | null;
  timeline?: string | null;
  report?: string | null;
  remediation_plan?: string | null;
  threat_hunt_queries?: string | null;
  jira_ticket?: string | null;
  artifacts: ForensicArtifact[];
  threat_intel: Record<string, ThreatIntelEntry>;
  checkpoint?: {
    completed_nodes: string[];
    last_node?: string | null;
    updated_at?: string;
  } | null;
  grounding?: {
    status: string;
    grounding_score: number;
    grounded_claims: string[];
    ungrounded_claims: string[];
    claim_sources?: Record<string, string[]>;
  };
  graph_metrics?: {
    node_count: number;
    edge_count: number;
    top_pivots: Array<{
      id: string;
      label: string;
      group: string;
      degree: number;
      betweenness: number;
    }>;
    attack_chains: Array<{
      hops: string[];
      node_ids: string[];
      relations: string[];
      kind: string;
    }>;
  };
  ingest_hashes?: Array<{
    filename: string;
    sha256: string;
    bytes: number;
    ingested_at: string;
  }>;
  elapsed_label?: string;
}

export interface ProgressLogEntry {
  node: string;
  label: string;
  message: string;
  pct: number;
}

export interface CaseProgress {
  case_id: string;
  status: string;
  progress: number;
  current_stage: string;
  completed_nodes: string[];
  logs: ProgressLogEntry[];
  elapsed_seconds: number;
  error?: string | null;
}

export interface SigmaRuleMeta {
  file: string;
  title: string;
  level: string;
  product: string;
  tags: string[];
  custom?: boolean;
}

export interface YaraFileMeta {
  file: string;
  rules: string[];
  count: number;
  custom?: boolean;
}

export interface SystemStatus {
  version: string;
  airgapped: boolean;
  ollama_base_url: string;
  ollama_online: boolean;
  ollama_models: string[];
  default_model?: string;
  ollama_keep_alive?: string;
  ollama_num_ctx?: number;
  ollama_reasoning?: boolean;
  sigma_rules: SigmaRuleMeta[];
  yara_files: YaraFileMeta[];
  yara_total_rules: number;
  syslog_receiver_active?: boolean;
  syslog_port?: number;
  syslog_tcp_active?: boolean;
  syslog_tcp_port?: number;
  auth_enabled?: boolean;
  worker_mode?: string;
  allowlist_count?: number;
  offline_feed_count?: number;
  kb_stats?: KBStats;
}

export interface BenchmarkScenarioResult {
  scenario: string;
  category: string;
  artifacts_parsed: number;
  sigma_matches: number;
  ioc_precision: number;
  ioc_recall: number;
  ioc_f1: number;
  sigma_ttp_precision: number;
  sigma_ttp_recall: number;
  hybrid_ttp_recall: number;
  causality_fidelity: number;
  latency_seconds: number;
  speedup_vs_human: number;
}

export interface BenchmarkReport {
  scenarios_evaluated: number;
  avg_ioc_precision: number;
  avg_ioc_recall: number;
  avg_ioc_f1: number;
  avg_ttp_recall: number;
  avg_causality_fidelity: number;
  avg_latency_seconds: number;
  human_baseline_seconds: number;
  results: BenchmarkScenarioResult[];
}

export interface EmulationScenarioResult {
  technique_id: string;
  technique_name: string;
  pass1_artifacts: number;
  baseline_sigma_hits: number;
  generated_rule_hits_on_replay: number;
  blocked_iocs: string[];
  containment_verified: boolean;
  sigma_yaml: string;
}

export interface EmulationReport {
  techniques_emulated: number;
  verified_contained: number;
  containment_rate: number;
  results: EmulationScenarioResult[];
}

export interface LiveScrapeResponse {
  os_platform: string;
  hostname: string;
  collected_at: string;
  sources: {
    processes: number;
    network_sockets: number;
    auth_security_logs: number;
    persistence?: number;
    sigma_matches: number;
  };
  warnings: string[];
  artifacts_count: number;
  artifacts: ForensicArtifact[];
  case_id?: string | null;
}

export interface WatchScanResponse {
  watch_dir: string;
  scanned_at: string;
  new_files: string[];
  artifacts_count: number;
  artifacts: ForensicArtifact[];
  sigma_hits: number;
  case_id?: string | null;
}

export interface SSHCollectPayload {
  host: string;
  username: string;
  port: number;
  password?: string;
  key_path?: string;
  private_key_pem?: string;
  key_passphrase?: string;
  include_processes: boolean;
  include_sockets: boolean;
  include_logs: boolean;
  include_persistence?: boolean;
  log_minutes: number;
  custom_log_path?: string;
  expected_host_fingerprint?: string;
  strict_host_key?: boolean;
  auto_investigate: boolean;
  llm_model: string;
}

export interface WinRMCollectPayload {
  host: string;
  username: string;
  password: string;
  port: number;
  use_ssl: boolean;
  verify_ssl: boolean;
  include_processes: boolean;
  include_sockets: boolean;
  include_logs: boolean;
  include_persistence?: boolean;
  auto_investigate: boolean;
  llm_model: string;
}

export interface SSHCollectResponse {
  target_host: string;
  remote_os: string;
  hostname: string;
  collected_at: string;
  sources: {
    processes: number;
    network_sockets: number;
    auth_security_logs: number;
    persistence?: number;
    sigma_matches: number;
  };
  warnings: string[];
  artifacts_count: number;
  artifacts: ForensicArtifact[];
  case_id?: string | null;
  host_results?: Array<{
    host: string;
    hostname: string;
    status: string;
    artifacts_count: number;
    error?: string;
  }>;
}

export interface SSHBatchCollectPayload extends Omit<SSHCollectPayload, 'host'> {
  hosts: string[];
}

export type CloudProviderId = 'aws' | 'azure' | 'gcp' | 'oci';

export interface CloudSSOStatus {
  aws: {
    local_sso_active: boolean;
    cli_available: boolean;
    sso_start_url: string;
    sso_region: string;
    profiles: Array<{
      profile: string;
      region: string;
      has_sso: boolean;
      sso_account_id: string;
      sso_role_name: string;
    }>;
    supports_browser_sso: boolean;
  };
  azure: {
    local_sso_active: boolean;
    cli_available: boolean;
    supports_browser_sso: boolean;
  };
  gcp: {
    local_sso_active: boolean;
    adc_present: boolean;
    cli_available: boolean;
    default_project_id: string;
    supports_browser_sso: boolean;
  };
  oci: {
    local_sso_active: boolean;
    cli_available: boolean;
    profiles: Array<{
      profile: string;
      region: string;
      auth_mode: string;
      tenancy_hint: string;
    }>;
    supports_browser_sso: boolean;
  };
}

export interface CloudSSOStartResponse {
  flow_id: string;
  provider: string;
  status: string;
  verification_uri: string;
  verification_uri_complete: string;
  user_code: string;
  expires_in: number;
  interval: number;
}

export interface CloudSSOPollResponse {
  flow_id: string;
  provider: string;
  status: 'pending' | 'authenticated';
  accounts?: Array<{ account_id: string; account_name: string; roles: string[] }>;
  subscriptions?: Array<{ subscription_id: string; display_name: string }>;
  projects?: Array<{ project_id: string; name: string }>;
}

export interface CloudCollectPayload {
  provider: CloudProviderId;
  lookback_hours: number;
  max_events: number;
  auto_investigate: boolean;
  llm_model: string;
  use_sso?: boolean;
  sso_flow_id?: string;
  aws_access_key_id?: string;
  aws_secret_access_key?: string;
  aws_session_token?: string;
  aws_region?: string;
  aws_profile?: string;
  aws_account_id?: string;
  aws_role_name?: string;
  azure_subscription_id?: string;
  azure_bearer_token?: string;
  azure_tenant_id?: string;
  azure_client_id?: string;
  azure_client_secret?: string;
  gcp_project_id?: string;
  gcp_bearer_token?: string;
  gcp_service_account_json?: string;
  oci_region?: string;
  oci_compartment_id?: string;
  oci_profile?: string;
  oci_tenancy_ocid?: string;
  oci_user_ocid?: string;
  oci_fingerprint?: string;
  oci_private_key_pem?: string;
  oci_session_token?: string;
}

export interface CloudCollectResponse {
  provider: string;
  region?: string;
  subscription_id?: string;
  project_id?: string;
  compartment_id?: string;
  collected_at: string;
  raw_events_count: number;
  sigma_matches: number;
  artifacts_count: number;
  artifacts: ForensicArtifact[];
  case_id?: string | null;
}

export interface CaseAskResponse {
  case_id: string;
  llm_model: string;
  question: string;
  answer: string;
  referenced_artifacts: number;
}

export interface ScheduleJob {
  id: string;
  name: string;
  target_type: 'watch_folder' | 'host_scrape';
  interval_minutes: number;
  config: Record<string, unknown>;
  auto_investigate: boolean;
  llm_model: string;
  enabled: boolean;
  last_run_at?: string | null;
  last_status?: string | null;
  last_hits: number;
}

export interface SoarDispatchResponse {
  status: string;
  action_type: string;
  payload_format?: string;
  target?: string;
  http_status?: number;
  exit_code?: number;
  command?: string;
  note?: string;
  payload?: Record<string, unknown>;
}

export interface BurstConfig {
  enabled: boolean;
  threshold: number;
  window_minutes: number;
  cooldown_minutes: number;
  fast_mode: boolean;
  llm_model: string;
}

export interface AuditLogEntry {
  id: string;
  timestamp: string;
  actor: string;
  action: string;
  target: string;
  status: string;
  details: string;
}

export interface WorkerJobEntry {
  id: string;
  case_id: string;
  status: string;
  created_at: string;
  started_at?: string | null;
  completed_at?: string | null;
  error?: string | null;
}

export interface AllowlistEntry {
  id: string;
  pattern: string;
  kind: string;
  note?: string;
  created_at: string;
}

export interface OfflineFeedSummary {
  feed_name: string;
  indicator_count: number;
  last_added: string;
}

export interface CustomRuleItem {
  rule_type: 'sigma' | 'yara';
  filename: string;
  content: string;
}

export interface CustomRuleTestResult {
  valid: boolean;
  matches_count: number;
  matches: ForensicArtifact[];
}

export interface CaseDiffReport {
  base_id: string;
  target_id: string;
  base_count: number;
  target_count: number;
  added_artifacts: ForensicArtifact[];
  removed_artifacts: ForensicArtifact[];
  added_iocs: string[];
  removed_iocs: string[];
  new_ttps: string[];
}

export interface KBStats {
  available: boolean;
  db_path?: string;
  total_documents: number;
  categories: {
    technique: number;
    group: number;
    software: number;
    mitigation: number;
    other: number;
  };
}

export interface IocSearchMatch {
  case_id: string;
  timestamp: string;
  status: string;
  llm_model: string;
  severity: string;
  severity_score: number;
  hit_count: number;
  matched_iocs: string[];
  matched_hosts: string[];
  verdicts: Record<string, string>;
  sample_artifacts: ForensicArtifact[];
  report_match: boolean;
}

export interface IocSearchResponse {
  query: string;
  total_cases_matched: number;
  total_artifact_hits: number;
  matches: IocSearchMatch[];
}

export interface CasesAnalyticsResponse {
  total_cases: number;
  total_artifacts: number;
  unique_iocs_count: number;
  by_status: Record<string, number>;
  by_severity: Record<string, number>;
  top_ttps: Array<{ technique: string; cases: number }>;
  top_iocs: Array<{ ioc: string; cases: number }>;
  top_hosts: Array<{ host: string; cases: number }>;
}

export interface KBSearchMatch {
  technique_id: string;
  category: string;
  name: string;
  description: string;
  distance: number;
}

export interface KBSearchResponse {
  query: string;
  category: string;
  matches: KBSearchMatch[];
}
