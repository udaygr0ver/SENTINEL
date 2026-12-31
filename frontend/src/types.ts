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
}

export interface ThreatIntelEntry {
  virustotal?: {
    malicious?: number;
    suspicious?: number;
    harmless?: number;
    link?: string;
    error?: string;
  };
  abuseipdb?: {
    confidence_score?: number;
    total_reports?: number;
    link?: string;
    error?: string;
  };
}

export interface CaseDetail {
  id: string;
  timestamp: string;
  llm_model: string;
  status: string;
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
}

export interface YaraFileMeta {
  file: string;
  rules: string[];
  count: number;
}

export interface SystemStatus {
  version: string;
  airgapped: boolean;
  ollama_base_url: string;
  ollama_online: boolean;
  ollama_models: string[];
  sigma_rules: SigmaRuleMeta[];
  yara_files: YaraFileMeta[];
  yara_total_rules: number;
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
  log_minutes: number;
  custom_log_path?: string;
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
    sigma_matches: number;
  };
  warnings: string[];
  artifacts_count: number;
  artifacts: ForensicArtifact[];
  case_id?: string | null;
}

export interface CloudCollectPayload {
  provider: 'aws' | 'azure';
  lookback_hours: number;
  max_events: number;
  auto_investigate: boolean;
  llm_model: string;
  aws_access_key_id?: string;
  aws_secret_access_key?: string;
  aws_session_token?: string;
  aws_region?: string;
  azure_subscription_id?: string;
  azure_bearer_token?: string;
  azure_tenant_id?: string;
  azure_client_id?: string;
  azure_client_secret?: string;
}

export interface CloudCollectResponse {
  provider: string;
  region?: string;
  subscription_id?: string;
  collected_at: string;
  raw_events_count: number;
  sigma_matches: number;
  artifacts_count: number;
  artifacts: ForensicArtifact[];
  case_id?: string | null;
}
