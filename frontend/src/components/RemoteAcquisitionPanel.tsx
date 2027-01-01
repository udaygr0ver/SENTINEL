import React, { useEffect, useRef, useState } from 'react';
import {
  CheckCircle2,
  Cloud,
  ExternalLink,
  FileKey2,
  Key,
  Lock,
  LogIn,
  RefreshCw,
  ShieldAlert,
  Terminal,
  Trash2,
  UploadCloud,
} from 'lucide-react';
import { api } from '../api';
import type {
  CaseDetail,
  CloudProviderId,
  CloudSSOPollResponse,
  CloudSSOStartResponse,
  CloudSSOStatus,
} from '../types';

interface RemoteAcquisitionPanelProps {
  mode: 'ssh' | 'cloud';
  llmModel: string;
  onCaseStarted: (caseId: string) => void;
  onInstantSnapshot: (snapshot: CaseDetail) => void;
}

const PROVIDER_LABELS: Record<CloudProviderId, string> = {
  aws: 'AWS CloudTrail',
  azure: 'Microsoft Azure',
  gcp: 'Google Cloud (GCP)',
  oci: 'Oracle Cloud (OCI)',
};

export const RemoteAcquisitionPanel: React.FC<RemoteAcquisitionPanelProps> = ({
  mode,
  llmModel,
  onCaseStarted,
  onInstantSnapshot,
}) => {
  // Remote OS transport mode (SSH vs WinRM)
  const [remoteTransport, setRemoteTransport] = useState<'ssh' | 'winrm'>('ssh');
  // SSH form state
  const [sshBatchMode, setSshBatchMode] = useState(false);
  const [sshHost, setSshHost] = useState('');
  const [sshBatchHosts, setSshBatchHosts] = useState('');
  const [sshPort, setSshPort] = useState(22);
  const [sshUser, setSshUser] = useState('ubuntu');
  const [sshAuthType, setSshAuthType] = useState<'upload_key' | 'password' | 'private_key' | 'agent'>('upload_key');
  const [sshKeyFile, setSshKeyFile] = useState<File | null>(null);
  const [sshKeyDragOver, setSshKeyDragOver] = useState(false);
  const [sshKeyPassphrase, setSshKeyPassphrase] = useState('');
  const [sshPassword, setSshPassword] = useState('');
  const [sshPrivateKey, setSshPrivateKey] = useState('');
  const [sshFingerprint, setSshFingerprint] = useState('');
  const [sshStrictHostKey, setSshStrictHostKey] = useState(false);
  const keyFileInputRef = useRef<HTMLInputElement | null>(null);
  // WinRM state
  const [winrmHost, setWinrmHost] = useState('');
  const [winrmPort, setWinrmPort] = useState(5986);
  const [winrmSsl, setWinrmSsl] = useState(true);
  const [winrmUser, setWinrmUser] = useState('Administrator');
  const [winrmPass, setWinrmPass] = useState('');
  const [sshProcs, setSshProcs] = useState(true);
  const [sshSockets, setSshSockets] = useState(true);
  const [sshLogs, setSshLogs] = useState(true);
  const [sshPersistence, setSshPersistence] = useState(true);
  const [sshLogMinutes, setSshLogMinutes] = useState(15);
  const [sshCustomLog, setSshCustomLog] = useState('');
  const [sshAi, setSshAi] = useState(true);

  // Cloud form & SSO state
  const [cloudProvider, setCloudProvider] = useState<CloudProviderId>('aws');
  const [cloudAuthMode, setCloudAuthMode] = useState<'sso' | 'manual'>('sso');
  const [ssoStatus, setSsoStatus] = useState<CloudSSOStatus | null>(null);
  const [ssoLoading, setSsoLoading] = useState(false);
  const [ssoFlow, setSsoFlow] = useState<CloudSSOStartResponse | null>(null);
  const [ssoPoll, setSsoPoll] = useState<CloudSSOPollResponse | null>(null);
  const [ssoBusy, setSsoBusy] = useState(false);

  // AWS fields
  const [awsRegion, setAwsRegion] = useState('us-east-1');
  const [awsProfile, setAwsProfile] = useState('default');
  const [awsSsoStartUrl, setAwsSsoStartUrl] = useState('');
  const [awsSsoRegion, setAwsSsoRegion] = useState('us-east-1');
  const [awsAccountId, setAwsAccountId] = useState('');
  const [awsRoleName, setAwsRoleName] = useState('');
  const [awsAccessKey, setAwsAccessKey] = useState('');
  const [awsSecretKey, setAwsSecretKey] = useState('');
  const [awsSessionToken, setAwsSessionToken] = useState('');

  // Azure fields
  const [azureSubId, setAzureSubId] = useState('');
  const [azureAuthMode, setAzureAuthMode] = useState<'sp' | 'bearer'>('sp');
  const [azureTenantId, setAzureTenantId] = useState('');
  const [azureClientId, setAzureClientId] = useState('');
  const [azureClientSecret, setAzureClientSecret] = useState('');
  const [azureBearer, setAzureBearer] = useState('');

  // GCP fields
  const [gcpProjectId, setGcpProjectId] = useState('');
  const [gcpOAuthClientId, setGcpOAuthClientId] = useState('');
  const [gcpOAuthClientSecret, setGcpOAuthClientSecret] = useState('');
  const [gcpSaFileName, setGcpSaFileName] = useState('');
  const [gcpSaJson, setGcpSaJson] = useState('');
  const [gcpBearer, setGcpBearer] = useState('');
  const gcpFileInputRef = useRef<HTMLInputElement | null>(null);

  // OCI fields
  const [ociRegion, setOciRegion] = useState('us-ashburn-1');
  const [ociProfile, setOciProfile] = useState('DEFAULT');
  const [ociCompartmentId, setOciCompartmentId] = useState('');
  const [ociTenancyOcid, setOciTenancyOcid] = useState('');
  const [ociUserOcid, setOciUserOcid] = useState('');
  const [ociFingerprint, setOciFingerprint] = useState('');
  const [ociPemFileName, setOciPemFileName] = useState('');
  const [ociPrivateKeyPem, setOciPrivateKeyPem] = useState('');
  const [ociSessionToken, setOciSessionToken] = useState('');
  const ociFileInputRef = useRef<HTMLInputElement | null>(null);

  const [cloudHours, setCloudHours] = useState(24);
  const [cloudMaxEvents, setCloudMaxEvents] = useState(50);
  const [cloudAi, setCloudAi] = useState(true);

  const [busy, setBusy] = useState(false);
  const [statusMsg, setStatusMsg] = useState('');
  const [errMsg, setErrMsg] = useState('');

  const loadSsoStatus = async () => {
    setSsoLoading(true);
    try {
      const st = await api.getCloudSsoStatus();
      setSsoStatus(st);
      if (st.aws.sso_start_url && !awsSsoStartUrl) setAwsSsoStartUrl(st.aws.sso_start_url);
      if (st.aws.sso_region) setAwsSsoRegion(st.aws.sso_region);
      if (st.aws.profiles.length > 0) setAwsProfile(st.aws.profiles[0].profile);
      if (st.gcp.default_project_id && !gcpProjectId) setGcpProjectId(st.gcp.default_project_id);
      if (st.oci.profiles.length > 0) {
        setOciProfile(st.oci.profiles[0].profile);
        setOciRegion(st.oci.profiles[0].region || 'us-ashburn-1');
      }
    } catch {
      // Non-fatal if status check unavailable
    } finally {
      setSsoLoading(false);
    }
  };

  useEffect(() => {
    if (mode === 'cloud') {
      loadSsoStatus().catch(() => {});
    }
  }, [mode]);

  // Poll active Device Authorization SSO flow until user approves in browser
  useEffect(() => {
    if (!ssoFlow || ssoPoll?.status === 'authenticated') return;
    const ms = Math.max(3, ssoFlow.interval || 5) * 1000;
    const timer = window.setInterval(async () => {
      try {
        const p = await api.pollCloudSso(ssoFlow.flow_id);
        setSsoPoll(p);
        if (p.status === 'authenticated') {
          if (p.accounts && p.accounts.length > 0) {
            setAwsAccountId(p.accounts[0].account_id);
            setAwsRoleName(p.accounts[0].roles[0] || '');
          }
          if (p.subscriptions && p.subscriptions.length > 0) {
            setAzureSubId(p.subscriptions[0].subscription_id);
          }
          if (p.projects && p.projects.length > 0) {
            setGcpProjectId(p.projects[0].project_id);
          }
        }
      } catch (err) {
        setErrMsg(err instanceof Error ? err.message : String(err));
        setSsoFlow(null);
      }
    }, ms);
    return () => window.clearInterval(timer);
  }, [ssoFlow, ssoPoll]);

  const handleSelectCloudProvider = (next: CloudProviderId) => {
    setCloudProvider(next);
    setErrMsg('');
    setStatusMsg('');
    if (ssoFlow && ssoFlow.provider !== next) {
      setSsoFlow(null);
      setSsoPoll(null);
    }
  };

  const handleStartSso = async () => {
    setSsoBusy(true);
    setErrMsg('');
    setStatusMsg('');
    try {
      const flow = await api.startCloudSso({
        provider: cloudProvider,
        aws_sso_start_url: cloudProvider === 'aws' ? (awsSsoStartUrl.trim() || undefined) : undefined,
        aws_sso_region: cloudProvider === 'aws' ? awsSsoRegion : undefined,
        azure_tenant_id: cloudProvider === 'azure' ? (azureTenantId.trim() || undefined) : undefined,
        gcp_oauth_client_id: cloudProvider === 'gcp' ? (gcpOAuthClientId.trim() || undefined) : undefined,
        gcp_oauth_client_secret: cloudProvider === 'gcp' ? (gcpOAuthClientSecret.trim() || undefined) : undefined,
      });
      setSsoFlow(flow);
      setSsoPoll({ flow_id: flow.flow_id, provider: flow.provider, status: 'pending' });
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setSsoBusy(false);
    }
  };

  const handlePollNow = async () => {
    if (!ssoFlow) return;
    setSsoBusy(true);
    try {
      const p = await api.pollCloudSso(ssoFlow.flow_id);
      setSsoPoll(p);
      if (p.accounts && p.accounts.length > 0 && !awsAccountId) {
        setAwsAccountId(p.accounts[0].account_id);
        setAwsRoleName(p.accounts[0].roles[0] || '');
      }
      if (p.subscriptions && p.subscriptions.length > 0 && !azureSubId) {
        setAzureSubId(p.subscriptions[0].subscription_id);
      }
      if (p.projects && p.projects.length > 0 && !gcpProjectId) {
        setGcpProjectId(p.projects[0].project_id);
      }
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setSsoBusy(false);
    }
  };

  const handleSshCollect = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrMsg('');
    setStatusMsg('');
    if (remoteTransport === 'winrm') {
      setBusy(true);
      try {
        const res = await api.collectRemoteWinrm({
          host: winrmHost,
          username: winrmUser,
          password: winrmPass,
          port: winrmPort,
          use_ssl: winrmSsl,
          verify_ssl: false,
          include_processes: sshProcs,
          include_sockets: sshSockets,
          include_logs: sshLogs,
          include_persistence: sshPersistence,
          auto_investigate: sshAi,
          llm_model: llmModel,
        });
        setStatusMsg(
          `Collected ${res.artifacts_count} artifacts from ${res.hostname} (${res.remote_os}) — Processes: ${res.sources.processes}, Sockets: ${res.sources.network_sockets}, Security Events: ${res.sources.auth_security_logs}, Sigma Hits: ${res.sources.sigma_matches}`,
        );
        if (res.case_id) {
          onCaseStarted(res.case_id);
        } else {
          onInstantSnapshot({
            id: `live-winrm-${Date.now()}`,
            timestamp: res.collected_at,
            llm_model: llmModel,
            status: 'SNAPSHOT',
            artifacts: res.artifacts,
            threat_intel: {},
            endpoint_summary: `Remote WinRM scrape on ${res.hostname}.`,
            network_summary: `Enumerated ${res.sources.network_sockets} Windows sockets over WinRM.`,
            memory_summary: 'N/A',
            email_summary: 'N/A',
            timeline: `Remote Windows WinRM acquisition from \`${res.hostname}\` (${res.target_host}) at \`${res.collected_at}\`.`,
            report: `# Remote WinRM Snapshot (${res.hostname})\n\nCollected **${res.artifacts_count}** normalized Windows artifacts.`,
            elapsed_label: 'Remote WinRM',
          });
        }
      } catch (err) {
        setErrMsg(err instanceof Error ? err.message : String(err));
      } finally {
        setBusy(false);
      }
      return;
    }

    if (sshAuthType === 'upload_key' && !sshKeyFile) {
      setErrMsg('Please upload an SSH private key file (or switch Auth Method).');
      return;
    }
    setBusy(true);
    try {
      const res = sshBatchMode
        ? await (async () => {
            const hostList = sshBatchHosts
              .split(/[\n,]+/)
              .map((h) => h.trim())
              .filter(Boolean);
            const uploadedPem =
              sshAuthType === 'upload_key' && sshKeyFile ? await sshKeyFile.text() : undefined;
            return api.collectRemoteSshBatch({
              hosts: hostList,
              port: sshPort,
              username: sshUser,
              password: sshAuthType === 'password' ? sshPassword : undefined,
              private_key_pem:
                sshAuthType === 'private_key' ? sshPrivateKey : uploadedPem,
              key_passphrase: sshKeyPassphrase || undefined,
              include_processes: sshProcs,
              include_sockets: sshSockets,
              include_logs: sshLogs,
              include_persistence: sshPersistence,
              log_minutes: sshLogMinutes,
              custom_log_path: sshCustomLog.trim() || undefined,
              expected_host_fingerprint: sshFingerprint.trim() || undefined,
              strict_host_key: sshStrictHostKey,
              auto_investigate: sshAi,
              llm_model: llmModel,
            });
          })()
        : sshAuthType === 'upload_key' && sshKeyFile
        ? await api.collectRemoteSshWithKeyFile({
            host: sshHost,
            port: sshPort,
            username: sshUser,
            keyFile: sshKeyFile,
            keyPassphrase: sshKeyPassphrase || undefined,
            includeProcesses: sshProcs,
            includeSockets: sshSockets,
            includeLogs: sshLogs,
            includePersistence: sshPersistence,
            logMinutes: sshLogMinutes,
            customLogPath: sshCustomLog.trim() || undefined,
            expectedHostFingerprint: sshFingerprint.trim() || undefined,
            strictHostKey: sshStrictHostKey,
            autoInvestigate: sshAi,
            llmModel,
          })
        : await api.collectRemoteSsh({
            host: sshHost,
            port: sshPort,
            username: sshUser,
            password: sshAuthType === 'password' ? sshPassword : undefined,
            private_key_pem: sshAuthType === 'private_key' ? sshPrivateKey : undefined,
            key_passphrase: sshAuthType === 'private_key' ? sshKeyPassphrase || undefined : undefined,
            include_processes: sshProcs,
            include_sockets: sshSockets,
            include_logs: sshLogs,
            include_persistence: sshPersistence,
            log_minutes: sshLogMinutes,
            custom_log_path: sshCustomLog.trim() || undefined,
            expected_host_fingerprint: sshFingerprint.trim() || undefined,
            strict_host_key: sshStrictHostKey,
            auto_investigate: sshAi,
            llm_model: llmModel,
          });
      setStatusMsg(
        `Collected ${res.artifacts_count} artifacts from ${res.hostname} (${res.remote_os}) — Processes: ${res.sources.processes}, Sockets: ${res.sources.network_sockets}, Auth Logs: ${res.sources.auth_security_logs}, Sigma Hits: ${res.sources.sigma_matches}` +
          (res.warnings.length ? ` | Notes: ${res.warnings.join('; ')}` : ''),
      );
      if (res.case_id) {
        onCaseStarted(res.case_id);
      } else {
        onInstantSnapshot({
          id: `live-ssh-${Date.now()}`,
          timestamp: res.collected_at,
          llm_model: llmModel,
          status: 'SNAPSHOT',
          artifacts: res.artifacts,
          threat_intel: {},
          endpoint_summary: `Remote SSH scrape on ${res.hostname} (${res.remote_os}).`,
          network_summary: `Enumerated ${res.sources.network_sockets} sockets over SSH.`,
          memory_summary: 'N/A',
          email_summary: 'N/A',
          timeline: `Read-only SSH forensic collection from \`${res.hostname}\` (${res.target_host}) at \`${res.collected_at}\`.`,
          report: `# Remote SSH Snapshot (${res.hostname})\n\nTarget: \`${res.target_host}\` (${res.remote_os})\nCollected **${res.artifacts_count}** normalized artifacts.`,
          elapsed_label: 'Remote SSH',
        });
      }
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleCloudCollect = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErrMsg('');
    setStatusMsg('');
    const usingSso = cloudAuthMode === 'sso';
    const flowId = usingSso && ssoPoll?.status === 'authenticated' ? ssoPoll.flow_id : undefined;

    try {
      const payload = {
        provider: cloudProvider,
        lookback_hours: cloudHours,
        max_events: cloudMaxEvents,
        auto_investigate: cloudAi,
        llm_model: llmModel,
        use_sso: usingSso,
        sso_flow_id: flowId,
        ...(cloudProvider === 'aws'
          ? {
              aws_region: awsRegion,
              ...(usingSso
                ? {
                    aws_profile: awsProfile || undefined,
                    aws_account_id: awsAccountId || undefined,
                    aws_role_name: awsRoleName || undefined,
                  }
                : {
                    aws_access_key_id: awsAccessKey,
                    aws_secret_access_key: awsSecretKey,
                    aws_session_token: awsSessionToken || undefined,
                  }),
            }
          : cloudProvider === 'azure'
          ? {
              azure_subscription_id: azureSubId || undefined,
              ...(usingSso
                ? {}
                : {
                    azure_bearer_token: azureAuthMode === 'bearer' ? azureBearer : undefined,
                    azure_tenant_id: azureAuthMode === 'sp' ? azureTenantId : undefined,
                    azure_client_id: azureAuthMode === 'sp' ? azureClientId : undefined,
                    azure_client_secret: azureAuthMode === 'sp' ? azureClientSecret : undefined,
                  }),
            }
          : cloudProvider === 'gcp'
          ? {
              gcp_project_id: gcpProjectId || undefined,
              ...(usingSso
                ? {}
                : {
                    gcp_service_account_json: gcpSaJson.trim() || undefined,
                    gcp_bearer_token: gcpBearer.trim() || undefined,
                  }),
            }
          : {
              oci_region: ociRegion || undefined,
              oci_compartment_id: ociCompartmentId || undefined,
              ...(usingSso
                ? { oci_profile: ociProfile || 'DEFAULT' }
                : {
                    oci_tenancy_ocid: ociTenancyOcid || undefined,
                    oci_user_ocid: ociUserOcid || undefined,
                    oci_fingerprint: ociFingerprint || undefined,
                    oci_private_key_pem: ociPrivateKeyPem.trim() || undefined,
                    oci_session_token: ociSessionToken.trim() || undefined,
                  }),
            }),
      };

      const res = await api.collectCloudLogs(payload);
      setStatusMsg(
        `Parsed ${res.raw_events_count} raw ${res.provider} events into ${res.artifacts_count} normalized artifacts (${res.sigma_matches} Sigma alerts).`,
      );
      if (res.case_id) {
        onCaseStarted(res.case_id);
      } else {
        onInstantSnapshot({
          id: `live-cloud-${Date.now()}`,
          timestamp: res.collected_at,
          llm_model: llmModel,
          status: 'SNAPSHOT',
          artifacts: res.artifacts,
          threat_intel: {},
          endpoint_summary: `Ingested ${res.raw_events_count} ${res.provider} events.`,
          network_summary: 'Source IPs extracted from cloud API caller metadata.',
          memory_summary: 'N/A',
          email_summary: 'N/A',
          timeline: `Direct ${res.provider} API ingestion at \`${res.collected_at}\`.`,
          report: `# ${res.provider} Audit Snapshot\n\nParsed **${res.raw_events_count}** events -> **${res.artifacts_count}** normalized artifacts (${res.sigma_matches} Sigma matches).`,
          elapsed_label: res.provider,
        });
      }
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  if (mode === 'ssh') {
    return (
      <form onSubmit={handleSshCollect} style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontWeight: 700, fontSize: '0.94rem' }}>
            <Terminal size={16} color="#38bdf8" />
            Remote Host Acquisition (Read-Only SSH / Windows WinRM)
          </div>
          <span className="status-pill online">
            <Lock size={11} /> Temporary Keys Scrubbed &amp; Deleted Immediately After Collection
          </span>
        </div>

        <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', alignItems: 'center' }}>
          <button
            type="button"
            className={`btn btn-sm ${remoteTransport === 'ssh' ? 'btn-primary' : ''}`}
            onClick={() => setRemoteTransport('ssh')}
          >
            SSH (Linux / macOS)
          </button>
          <button
            type="button"
            className={`btn btn-sm ${remoteTransport === 'winrm' ? 'btn-primary' : ''}`}
            onClick={() => setRemoteTransport('winrm')}
          >
            WinRM (Remote Windows)
          </button>
          {remoteTransport === 'ssh' && (
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', fontSize: '0.78rem', cursor: 'pointer', marginLeft: '8px' }}>
              <input
                type="checkbox"
                checked={sshBatchMode}
                onChange={(e) => setSshBatchMode(e.target.checked)}
              />
              Multi-Host Batch Sweep
            </label>
          )}
        </div>

        {remoteTransport === 'winrm' ? (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
            <div style={{ display: 'grid', gridTemplateColumns: '2fr 90px 1.2fr 1.2fr', gap: '10px' }}>
              <div>
                <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Windows Host / IP</label>
                <input className="input mono" required placeholder="e.g. 192.168.1.80 or win-dc01.corp" value={winrmHost} onChange={(e) => setWinrmHost(e.target.value)} />
              </div>
              <div>
                <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Port</label>
                <input className="input mono" type="number" min={1} max={65535} value={winrmPort} onChange={(e) => setWinrmPort(Number(e.target.value))} />
              </div>
              <div>
                <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Username</label>
                <input className="input mono" required placeholder="Administrator" value={winrmUser} onChange={(e) => setWinrmUser(e.target.value)} />
              </div>
              <div>
                <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Password</label>
                <input className="input" type="password" required placeholder="Windows password" value={winrmPass} onChange={(e) => setWinrmPass(e.target.value)} />
              </div>
            </div>
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: '7px', fontSize: '0.82rem', cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={winrmSsl}
                onChange={(e) => {
                  const next = e.target.checked;
                  setWinrmSsl(next);
                  setWinrmPort(next ? 5986 : 5985);
                }}
              />
              Use HTTPS (WinRM over TLS :5986)
            </label>
          </div>
        ) : (
          <>
            <div style={{ display: 'grid', gridTemplateColumns: '2fr 90px 1.2fr 1.2fr', gap: '10px' }}>
          <div>
            <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>
              {sshBatchMode ? 'Target Hosts (comma/newline separated)' : 'Target Host / IP'}
            </label>
            {sshBatchMode ? (
              <textarea
                className="input mono"
                rows={2}
                required
                placeholder="web-01.corp, web-02.corp, 10.0.1.25"
                value={sshBatchHosts}
                onChange={(e) => setSshBatchHosts(e.target.value)}
              />
            ) : (
              <input className="input mono" required placeholder="e.g. 192.168.1.45 or web-01.local" value={sshHost} onChange={(e) => setSshHost(e.target.value)} />
            )}
          </div>
          <div>
            <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Port</label>
            <input className="input mono" type="number" min={1} max={65535} value={sshPort} onChange={(e) => setSshPort(Number(e.target.value))} />
          </div>
          <div>
            <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Username</label>
            <input className="input mono" required placeholder="ubuntu" value={sshUser} onChange={(e) => setSshUser(e.target.value)} />
          </div>
          <div>
            <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Auth Method</label>
            <select className="select" value={sshAuthType} onChange={(e) => setSshAuthType(e.target.value as typeof sshAuthType)}>
              <option value="upload_key">Upload SSH Key</option>
              <option value="password">Password</option>
              <option value="private_key">Paste PEM Key</option>
              <option value="agent">Local SSH Agent</option>
            </select>
          </div>
        </div>

        {sshAuthType === 'upload_key' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
            <input
              ref={keyFileInputRef}
              type="file"
              style={{ display: 'none' }}
              onChange={(e) => {
                const file = e.target.files?.[0] || null;
                if (file) setSshKeyFile(file);
              }}
            />
            <div
              className={`dropzone ${sshKeyDragOver ? 'drag-over' : ''}`}
              style={{ padding: '14px 16px' }}
              onClick={() => keyFileInputRef.current?.click()}
              onDragOver={(e) => {
                e.preventDefault();
                setSshKeyDragOver(true);
              }}
              onDragLeave={() => setSshKeyDragOver(false)}
              onDrop={(e) => {
                e.preventDefault();
                setSshKeyDragOver(false);
                const file = e.dataTransfer.files?.[0] || null;
                if (file) setSshKeyFile(file);
              }}
            >
              {sshKeyFile ? (
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '10px', textAlign: 'left' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <FileKey2 size={18} color="#34d399" />
                    <div>
                      <div className="mono" style={{ fontWeight: 700, fontSize: '0.84rem', color: '#6ee7b7' }}>
                        {sshKeyFile.name} ({Math.max(1, sshKeyFile.size)} B)
                      </div>
                      <div style={{ fontSize: '0.73rem', color: 'var(--text-secondary)' }}>
                        Stored temporarily with 0600 permissions and overwritten/deleted immediately after SSH disconnect
                      </div>
                    </div>
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm btn-danger"
                    onClick={(ev) => {
                      ev.stopPropagation();
                      setSshKeyFile(null);
                      if (keyFileInputRef.current) keyFileInputRef.current.value = '';
                    }}
                  >
                    <Trash2 size={12} /> Remove
                  </button>
                </div>
              ) : (
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '10px' }}>
                  <UploadCloud size={20} color="#38bdf8" />
                  <div style={{ textAlign: 'left' }}>
                    <div style={{ fontWeight: 700, fontSize: '0.86rem' }}>
                      Drop SSH private key file here or click to upload
                    </div>
                    <div style={{ fontSize: '0.74rem', color: 'var(--text-secondary)' }}>
                      Supports .pem, .key, id_ed25519, id_rsa, id_ecdsa (stored temporarily &amp; auto-purged after scrape)
                    </div>
                  </div>
                </div>
              )}
            </div>
            <div>
              <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Key Passphrase (Optional)</label>
              <input className="input" type="password" placeholder="Leave blank if the private key is unencrypted" value={sshKeyPassphrase} onChange={(e) => setSshKeyPassphrase(e.target.value)} />
            </div>
          </div>
        )}
        {sshAuthType === 'password' && (
          <div>
            <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>SSH Password</label>
            <input className="input" type="password" required placeholder="Remote user password" value={sshPassword} onChange={(e) => setSshPassword(e.target.value)} />
          </div>
        )}
        {sshAuthType === 'private_key' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
            <div>
              <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Private Key (PEM)</label>
              <textarea
                className="input mono"
                rows={3}
                required
                placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                value={sshPrivateKey}
                onChange={(e) => setSshPrivateKey(e.target.value)}
              />
            </div>
            <div>
              <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Key Passphrase (Optional)</label>
              <input className="input" type="password" placeholder="Leave blank if unencrypted" value={sshKeyPassphrase} onChange={(e) => setSshKeyPassphrase(e.target.value)} />
            </div>
          </div>
        )}

        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 180px', gap: '10px', alignItems: 'end' }}>
          <div>
            <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Optional Remote Log File Path</label>
            <input className="input mono" placeholder="Leave blank for /var/log/auth.log, secure, audit.log, journald, or macOS Unified Log" value={sshCustomLog} onChange={(e) => setSshCustomLog(e.target.value)} />
          </div>
          <div>
            <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Expected Host Key Fingerprint (Optional Pinning)</label>
            <input className="input mono" placeholder="SHA256:..." value={sshFingerprint} onChange={(e) => setSshFingerprint(e.target.value)} />
          </div>
          <div>
            <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>macOS Lookback (min)</label>
            <input className="input mono" type="number" min={5} max={180} value={sshLogMinutes} onChange={(e) => setSshLogMinutes(Number(e.target.value))} />
          </div>
        </div>
        <label style={{ display: 'inline-flex', alignItems: 'center', gap: '7px', fontSize: '0.8rem', color: 'var(--text-secondary)', cursor: 'pointer' }}>
          <input type="checkbox" checked={sshStrictHostKey} onChange={(e) => setSshStrictHostKey(e.target.checked)} />
          Enforce strict <code>known_hosts</code> validation (<code>RejectPolicy</code> for untrusted hosts)
        </label>
          </>
        )}

        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '16px', fontSize: '0.83rem' }}>
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', cursor: 'pointer' }}>
            <input type="checkbox" checked={sshProcs} onChange={(e) => setSshProcs(e.target.checked)} /> Running Processes
          </label>
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', cursor: 'pointer' }}>
            <input type="checkbox" checked={sshSockets} onChange={(e) => setSshSockets(e.target.checked)} /> Open Sockets
          </label>
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', cursor: 'pointer' }}>
            <input type="checkbox" checked={sshLogs} onChange={(e) => setSshLogs(e.target.checked)} /> OS Auth &amp; Security Logs
          </label>
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', cursor: 'pointer' }}>
            <input type="checkbox" checked={sshPersistence} onChange={(e) => setSshPersistence(e.target.checked)} /> Persistence (Cron / LaunchAgents / Run Keys)
          </label>
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', cursor: 'pointer' }}>
            <input type="checkbox" checked={sshAi} onChange={(e) => setSshAi(e.target.checked)} /> Run AI Correlation + SOAR
          </label>
        </div>

        <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            <Terminal size={14} /> {busy ? 'Connecting...' : remoteTransport === 'winrm' ? 'Connect WinRM & Collect Windows Telemetry' : 'Connect SSH & Collect Telemetry'}
          </button>
        </div>

        {statusMsg && (
          <div style={{ padding: '10px 12px', borderRadius: '8px', background: 'rgba(16, 185, 129, 0.1)', border: '1px solid rgba(16, 185, 129, 0.35)', color: '#6ee7b7', fontSize: '0.83rem' }}>
            {statusMsg}
          </div>
        )}
        {errMsg && (
          <div style={{ padding: '10px 12px', borderRadius: '8px', background: 'rgba(244, 63, 94, 0.12)', border: '1px solid rgba(244, 63, 94, 0.35)', color: '#fda4af', fontSize: '0.83rem' }}>
            {errMsg}
          </div>
        )}
      </form>
    );
  }

  const localSsoReady =
    cloudProvider === 'aws'
      ? ssoStatus?.aws.local_sso_active
      : cloudProvider === 'azure'
      ? ssoStatus?.azure.local_sso_active
      : cloudProvider === 'gcp'
      ? ssoStatus?.gcp.local_sso_active
      : ssoStatus?.oci.local_sso_active;

  const selectedAwsAccount = ssoPoll?.accounts?.find((a) => a.account_id === awsAccountId);

  return (
    <form onSubmit={handleCloudCollect} style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontWeight: 700, fontSize: '0.94rem' }}>
          <Cloud size={16} color="#38bdf8" />
          Multi-Cloud Audit Connector (AWS, Azure, GCP &amp; Oracle Cloud)
        </div>
        <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap', alignItems: 'center' }}>
          <span className={`status-pill ${localSsoReady || ssoPoll?.status === 'authenticated' ? 'online' : 'warn'}`}>
            {ssoPoll?.status === 'authenticated' ? (
              <>
                <CheckCircle2 size={11} /> Browser SSO Signed In
              </>
            ) : localSsoReady ? (
              <>
                <Lock size={11} /> Local SSO / CLI Session Active
              </>
            ) : (
              <>
                <ShieldAlert size={11} /> Explicit Outbound API Pull (Opt-In)
              </>
            )}
          </span>
          <button type="button" className="btn btn-sm" onClick={loadSsoStatus} disabled={ssoLoading} title="Re-scan local SSO sessions">
            <RefreshCw size={12} /> {ssoLoading ? 'Checking...' : 'Detect SSO'}
          </button>
        </div>
      </div>

      {/* 4 Cloud Provider Buttons */}
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px' }}>
        {(['aws', 'azure', 'gcp', 'oci'] as CloudProviderId[]).map((pid) => (
          <button
            key={pid}
            type="button"
            className={`btn btn-sm ${cloudProvider === pid ? 'btn-primary' : ''}`}
            onClick={() => handleSelectCloudProvider(pid)}
          >
            {PROVIDER_LABELS[pid]}
          </button>
        ))}
      </div>

      {/* Auth Mode Toggle: SSO / Active Session vs Manual Credentials */}
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px', alignItems: 'center', justifyContent: 'space-between', padding: '8px 12px', borderRadius: '8px', background: 'rgba(8, 13, 25, 0.7)', border: '1px solid var(--border-subtle)' }}>
        <div style={{ fontSize: '0.78rem', color: 'var(--text-secondary)' }}>
          Authentication Mode — choose <strong>SSO / Session Login</strong> to avoid typing static secret keys
        </div>
        <div style={{ display: 'flex', gap: '6px' }}>
          <button
            type="button"
            className={`btn btn-sm ${cloudAuthMode === 'sso' ? 'btn-primary' : ''}`}
            onClick={() => setCloudAuthMode('sso')}
          >
            <LogIn size={13} /> SSO / Session Login
          </button>
          <button
            type="button"
            className={`btn btn-sm ${cloudAuthMode === 'manual' ? 'btn-primary' : ''}`}
            onClick={() => setCloudAuthMode('manual')}
          >
            <Key size={13} /> Manual Keys / Upload File
          </button>
        </div>
      </div>

      {/* SSO Mode Panels (Zero mandatory static secrets!) */}
      {cloudAuthMode === 'sso' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', padding: '12px', borderRadius: '9px', background: 'rgba(15, 23, 42, 0.65)', border: '1px solid var(--border-subtle)' }}>
          {cloudProvider === 'aws' && (
            <>
              <div style={{ display: 'grid', gridTemplateColumns: '1.5fr 1fr 1fr', gap: '10px', alignItems: 'end' }}>
                <div>
                  <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>
                    AWS SSO Start URL {ssoStatus?.aws.local_sso_active ? '(Optional — Local SSO Detected)' : '(IAM Identity Center)'}
                  </label>
                  <input className="input mono" placeholder="https://my-org.awsapps.com/start" value={awsSsoStartUrl} onChange={(e) => setAwsSsoStartUrl(e.target.value)} />
                </div>
                <div>
                  <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>CloudTrail Region</label>
                  <input className="input mono" placeholder="us-east-1" value={awsRegion} onChange={(e) => setAwsRegion(e.target.value)} />
                </div>
                <button type="button" className="btn btn-primary" disabled={ssoBusy} onClick={handleStartSso}>
                  <LogIn size={14} /> {ssoBusy ? 'Starting SSO...' : 'Sign in with AWS SSO'}
                </button>
              </div>
              {ssoStatus && ssoStatus.aws.profiles.length > 0 && !ssoPoll?.accounts?.length && (
                <div>
                  <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Detected Local AWS Profile (~/.aws/config)</label>
                  <select className="select mono" value={awsProfile} onChange={(e) => setAwsProfile(e.target.value)}>
                    {ssoStatus.aws.profiles.map((p) => (
                      <option key={p.profile} value={p.profile}>
                        {p.profile} ({p.region}{p.has_sso ? ', SSO configured' : ''})
                      </option>
                    ))}
                  </select>
                </div>
              )}
              {ssoPoll?.status === 'authenticated' && ssoPoll.accounts && ssoPoll.accounts.length > 0 && (
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px' }}>
                  <div>
                    <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>SSO Account</label>
                    <select
                      className="select mono"
                      value={awsAccountId}
                      onChange={(e) => {
                        const accId = e.target.value;
                        setAwsAccountId(accId);
                        const acc = ssoPoll.accounts?.find((a) => a.account_id === accId);
                        setAwsRoleName(acc?.roles[0] || '');
                      }}
                    >
                      {ssoPoll.accounts.map((a) => (
                        <option key={a.account_id} value={a.account_id}>
                          {a.account_name} ({a.account_id})
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>SSO Role</label>
                    <select className="select mono" value={awsRoleName} onChange={(e) => setAwsRoleName(e.target.value)}>
                      {(selectedAwsAccount?.roles || []).map((r) => (
                        <option key={r} value={r}>{r}</option>
                      ))}
                    </select>
                  </div>
                </div>
              )}
            </>
          )}

          {cloudProvider === 'azure' && (
            <>
              <div style={{ display: 'grid', gridTemplateColumns: '1.2fr 1.2fr auto', gap: '10px', alignItems: 'end' }}>
                <div>
                  <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Directory / Tenant ID (Optional)</label>
                  <input className="input mono" placeholder="organizations (works for any Entra ID)" value={azureTenantId} onChange={(e) => setAzureTenantId(e.target.value)} />
                </div>
                <div>
                  <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Subscription (Auto-discovered on SSO)</label>
                  {ssoPoll?.subscriptions && ssoPoll.subscriptions.length > 0 ? (
                    <select className="select mono" value={azureSubId} onChange={(e) => setAzureSubId(e.target.value)}>
                      {ssoPoll.subscriptions.map((s) => (
                        <option key={s.subscription_id} value={s.subscription_id}>
                          {s.display_name} ({s.subscription_id.slice(0, 8)}...)
                        </option>
                      ))}
                    </select>
                  ) : (
                    <input className="input mono" placeholder="Optional unless using specific subscription" value={azureSubId} onChange={(e) => setAzureSubId(e.target.value)} />
                  )}
                </div>
                <button type="button" className="btn btn-primary" disabled={ssoBusy} onClick={handleStartSso}>
                  <LogIn size={14} /> {ssoBusy ? 'Starting SSO...' : 'Sign in with Microsoft SSO'}
                </button>
              </div>
              <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                {ssoStatus?.azure.local_sso_active
                  ? 'Active local Azure CLI session detected — you can click Pull directly or authenticate a fresh browser SSO session.'
                  : 'Click "Sign in with Microsoft SSO" to sign in via Microsoft Entra ID in your browser (no Client Secret required).'}
              </div>
            </>
          )}

          {cloudProvider === 'gcp' && (
            <>
              <div style={{ display: 'grid', gridTemplateColumns: '1.2fr 1fr 1fr auto', gap: '10px', alignItems: 'end' }}>
                <div>
                  <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>GCP Project ID (Auto-detected from gcloud/SSO)</label>
                  {ssoPoll?.projects && ssoPoll.projects.length > 0 ? (
                    <select className="select mono" value={gcpProjectId} onChange={(e) => setGcpProjectId(e.target.value)}>
                      {ssoPoll.projects.map((p) => (
                        <option key={p.project_id} value={p.project_id}>
                          {p.name} ({p.project_id})
                        </option>
                      ))}
                    </select>
                  ) : (
                    <input className="input mono" placeholder="e.g. my-prod-project-123" value={gcpProjectId} onChange={(e) => setGcpProjectId(e.target.value)} />
                  )}
                </div>
                <div>
                  <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>OAuth Device Client ID (Optional)</label>
                  <input className="input mono" placeholder="For browser Device SSO" value={gcpOAuthClientId} onChange={(e) => setGcpOAuthClientId(e.target.value)} />
                </div>
                <div>
                  <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>OAuth Client Secret (Optional)</label>
                  <input className="input" type="password" placeholder="Optional" value={gcpOAuthClientSecret} onChange={(e) => setGcpOAuthClientSecret(e.target.value)} />
                </div>
                <button type="button" className="btn btn-primary" disabled={ssoBusy} onClick={handleStartSso}>
                  <LogIn size={14} /> Google SSO
                </button>
              </div>
              <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                {ssoStatus?.gcp.local_sso_active
                  ? 'Active local gcloud / ADC session detected — click "Pull & Parse" directly with zero extra credentials.'
                  : 'Run `gcloud auth application-default login` on this host, provide an OAuth Desktop Client ID for browser Device SSO, or switch to Manual Keys / Upload File.'}
              </div>
            </>
          )}

          {cloudProvider === 'oci' && (
            <>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1.4fr', gap: '10px' }}>
                <div>
                  <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>OCI SSO / CLI Profile (~/.oci/config)</label>
                  {ssoStatus && ssoStatus.oci.profiles.length > 0 ? (
                    <select
                      className="select mono"
                      value={ociProfile}
                      onChange={(e) => {
                        setOciProfile(e.target.value);
                        const found = ssoStatus.oci.profiles.find((p) => p.profile === e.target.value);
                        if (found?.region) setOciRegion(found.region);
                      }}
                    >
                      {ssoStatus.oci.profiles.map((p) => (
                        <option key={p.profile} value={p.profile}>
                          {p.profile} ({p.region}, {p.auth_mode === 'sso_session' ? 'Browser SSO Token' : 'API Profile'})
                        </option>
                      ))}
                    </select>
                  ) : (
                    <input className="input mono" placeholder="DEFAULT" value={ociProfile} onChange={(e) => setOciProfile(e.target.value)} />
                  )}
                </div>
                <div>
                  <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>OCI Region</label>
                  <input className="input mono" placeholder="us-ashburn-1" value={ociRegion} onChange={(e) => setOciRegion(e.target.value)} />
                </div>
                <div>
                  <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Compartment OCID (Optional — defaults to Tenancy)</label>
                  <input className="input mono" placeholder="ocid1.compartment.oc1..aaaa" value={ociCompartmentId} onChange={(e) => setOciCompartmentId(e.target.value)} />
                </div>
              </div>
              <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                {ssoStatus?.oci.local_sso_active
                  ? 'Detected ~/.oci/config profile (supports `oci session authenticate` browser SSO security tokens automatically).'
                  : 'Sign into Oracle Cloud SSO once via `oci session authenticate` to populate ~/.oci/config, or switch to Manual Keys / Upload File.'}
              </div>
            </>
          )}

          {/* Browser Device Code Prompt Banner */}
          {ssoFlow && ssoPoll?.status !== 'authenticated' && (
            <div style={{ padding: '12px', borderRadius: '8px', background: 'rgba(56, 189, 248, 0.08)', border: '1px solid rgba(56, 189, 248, 0.35)', display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: '10px' }}>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                <div style={{ fontSize: '0.84rem', fontWeight: 700, color: '#7dd3fc' }}>
                  Complete SSO login in browser using verification code: <span className="mono" style={{ padding: '2px 8px', borderRadius: '5px', background: '#080d19', color: '#ffffff' }}>{ssoFlow.user_code}</span>
                </div>
                <div style={{ fontSize: '0.74rem', color: 'var(--text-secondary)' }}>
                  Waiting for SSO approval at <span className="mono">{ssoFlow.verification_uri}</span>...
                </div>
              </div>
              <div style={{ display: 'flex', gap: '8px' }}>
                <a
                  href={ssoFlow.verification_uri_complete || ssoFlow.verification_uri}
                  target="_blank"
                  rel="noreferrer"
                  className="btn btn-sm btn-primary"
                  style={{ textDecoration: 'none' }}
                >
                  <ExternalLink size={12} /> Open SSO Login
                </a>
                <button type="button" className="btn btn-sm" onClick={handlePollNow} disabled={ssoBusy}>
                  <RefreshCw size={12} /> Check Approval
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Manual Credentials / Key File Upload Panels */}
      {cloudAuthMode === 'manual' && cloudProvider === 'aws' && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '10px' }}>
          <div>
            <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>AWS Region</label>
            <input className="input mono" required placeholder="us-east-1" value={awsRegion} onChange={(e) => setAwsRegion(e.target.value)} />
          </div>
          <div>
            <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>AWS Access Key ID</label>
            <input className="input mono" required placeholder="AKIA... or ASIA..." value={awsAccessKey} onChange={(e) => setAwsAccessKey(e.target.value)} />
          </div>
          <div>
            <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>AWS Secret Access Key</label>
            <input className="input" type="password" required placeholder="IAM secret key" value={awsSecretKey} onChange={(e) => setAwsSecretKey(e.target.value)} />
          </div>
          <div>
            <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Session Token (STS Optional)</label>
            <input className="input" type="password" placeholder="Optional temporary STS token" value={awsSessionToken} onChange={(e) => setAwsSessionToken(e.target.value)} />
          </div>
        </div>
      )}

      {cloudAuthMode === 'manual' && cloudProvider === 'azure' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
          <div style={{ display: 'grid', gridTemplateColumns: '1.4fr 1fr', gap: '10px' }}>
            <div>
              <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Azure Subscription ID</label>
              <input className="input mono" required placeholder="00000000-0000-0000-0000-000000000000" value={azureSubId} onChange={(e) => setAzureSubId(e.target.value)} />
            </div>
            <div>
              <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Authentication Mode</label>
              <select className="select" value={azureAuthMode} onChange={(e) => setAzureAuthMode(e.target.value as 'sp' | 'bearer')}>
                <option value="sp">Service Principal (OAuth2)</option>
                <option value="bearer">Direct Bearer Token</option>
              </select>
            </div>
          </div>

          {azureAuthMode === 'sp' ? (
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '10px' }}>
              <div>
                <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Tenant ID</label>
                <input className="input mono" required placeholder="Directory (tenant) ID" value={azureTenantId} onChange={(e) => setAzureTenantId(e.target.value)} />
              </div>
              <div>
                <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Client ID</label>
                <input className="input mono" required placeholder="Application (client) ID" value={azureClientId} onChange={(e) => setAzureClientId(e.target.value)} />
              </div>
              <div>
                <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Client Secret</label>
                <input className="input" type="password" required placeholder="App secret" value={azureClientSecret} onChange={(e) => setAzureClientSecret(e.target.value)} />
              </div>
            </div>
          ) : (
            <div>
              <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Azure Management Bearer Token</label>
              <input className="input" type="password" required placeholder="eyJ0eXAiOiJKV1Qi..." value={azureBearer} onChange={(e) => setAzureBearer(e.target.value)} />
            </div>
          )}
        </div>
      )}

      {cloudAuthMode === 'manual' && cloudProvider === 'gcp' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
          <input
            ref={gcpFileInputRef}
            type="file"
            accept=".json"
            style={{ display: 'none' }}
            onChange={async (e) => {
              const file = e.target.files?.[0];
              if (!file) return;
              const txt = await file.text();
              setGcpSaFileName(file.name);
              setGcpSaJson(txt);
              try {
                const parsed = JSON.parse(txt);
                if (parsed.project_id && !gcpProjectId) setGcpProjectId(parsed.project_id);
              } catch {
                // Backend validates JSON clearly
              }
            }}
          />
          <div className="dropzone" style={{ padding: '12px 14px' }} onClick={() => gcpFileInputRef.current?.click()}>
            {gcpSaFileName ? (
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <FileKey2 size={16} color="#34d399" />
                  <span className="mono" style={{ fontSize: '0.82rem', color: '#6ee7b7' }}>{gcpSaFileName} (in-memory JSON loaded)</span>
                </div>
                <button
                  type="button"
                  className="btn btn-sm btn-danger"
                  onClick={(ev) => {
                    ev.stopPropagation();
                    setGcpSaFileName('');
                    setGcpSaJson('');
                  }}
                >
                  <Trash2 size={12} /> Remove
                </button>
              </div>
            ) : (
              <div style={{ fontSize: '0.82rem', color: 'var(--text-secondary)' }}>
                <UploadCloud size={16} color="#38bdf8" style={{ verticalAlign: 'middle', marginRight: '6px' }} />
                Click to upload GCP Service Account JSON key file (or enter Project ID + Bearer Token below)
              </div>
            )}
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1.5fr', gap: '10px' }}>
            <div>
              <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>GCP Project ID</label>
              <input className="input mono" placeholder="Auto-filled from Service Account JSON" value={gcpProjectId} onChange={(e) => setGcpProjectId(e.target.value)} />
            </div>
            <div>
              <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Bearer Token (Optional instead of JSON)</label>
              <input className="input" type="password" placeholder="ya29.a0..." value={gcpBearer} onChange={(e) => setGcpBearer(e.target.value)} />
            </div>
          </div>
        </div>
      )}

      {cloudAuthMode === 'manual' && cloudProvider === 'oci' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1.5fr 1fr', gap: '10px' }}>
            <div>
              <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>OCI Region</label>
              <input className="input mono" required placeholder="us-ashburn-1" value={ociRegion} onChange={(e) => setOciRegion(e.target.value)} />
            </div>
            <div>
              <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Compartment / Tenancy OCID</label>
              <input className="input mono" required placeholder="ocid1.tenancy.oc1..aaaa" value={ociCompartmentId || ociTenancyOcid} onChange={(e) => { setOciCompartmentId(e.target.value); if (!ociTenancyOcid) setOciTenancyOcid(e.target.value); }} />
            </div>
            <div>
              <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>SSO Session Token (Optional)</label>
              <input className="input" type="password" placeholder="Optional ST$... token" value={ociSessionToken} onChange={(e) => setOciSessionToken(e.target.value)} />
            </div>
          </div>
          {!ociSessionToken && (
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '10px' }}>
              <div>
                <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Tenancy OCID</label>
                <input className="input mono" placeholder="ocid1.tenancy.oc1.." value={ociTenancyOcid} onChange={(e) => setOciTenancyOcid(e.target.value)} />
              </div>
              <div>
                <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>User OCID</label>
                <input className="input mono" placeholder="ocid1.user.oc1.." value={ociUserOcid} onChange={(e) => setOciUserOcid(e.target.value)} />
              </div>
              <div>
                <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>API Key Fingerprint</label>
                <input className="input mono" placeholder="12:34:56:78:..." value={ociFingerprint} onChange={(e) => setOciFingerprint(e.target.value)} />
              </div>
            </div>
          )}
          <input
            ref={ociFileInputRef}
            type="file"
            accept=".pem,.key"
            style={{ display: 'none' }}
            onChange={async (e) => {
              const file = e.target.files?.[0];
              if (!file) return;
              setOciPemFileName(file.name);
              setOciPrivateKeyPem(await file.text());
            }}
          />
          <div className="dropzone" style={{ padding: '12px 14px' }} onClick={() => ociFileInputRef.current?.click()}>
            {ociPemFileName ? (
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <FileKey2 size={16} color="#34d399" />
                  <span className="mono" style={{ fontSize: '0.82rem', color: '#6ee7b7' }}>{ociPemFileName} (in-memory PEM loaded)</span>
                </div>
                <button
                  type="button"
                  className="btn btn-sm btn-danger"
                  onClick={(ev) => {
                    ev.stopPropagation();
                    setOciPemFileName('');
                    setOciPrivateKeyPem('');
                  }}
                >
                  <Trash2 size={12} /> Remove
                </button>
              </div>
            ) : (
              <div style={{ fontSize: '0.82rem', color: 'var(--text-secondary)' }}>
                <UploadCloud size={16} color="#38bdf8" style={{ verticalAlign: 'middle', marginRight: '6px' }} />
                Click to upload OCI RSA Private Key (.pem)
              </div>
            )}
          </div>
        </div>
      )}

      <div style={{ display: 'grid', gridTemplateColumns: '140px 140px 1fr auto', gap: '12px', alignItems: 'end' }}>
        <div>
          <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Lookback (hrs)</label>
          <input className="input mono" type="number" min={1} max={168} value={cloudHours} onChange={(e) => setCloudHours(Number(e.target.value))} />
        </div>
        <div>
          <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Max Events</label>
          <input className="input mono" type="number" min={1} max={200} value={cloudMaxEvents} onChange={(e) => setCloudMaxEvents(Number(e.target.value))} />
        </div>
        <label style={{ display: 'inline-flex', alignItems: 'center', gap: '7px', fontSize: '0.83rem', paddingBottom: '7px', cursor: 'pointer' }}>
          <input type="checkbox" checked={cloudAi} onChange={(e) => setCloudAi(e.target.checked)} />
          Run Full AI Correlation + SOAR
        </label>
        <button type="submit" className="btn btn-primary" disabled={busy}>
          <Key size={14} /> {busy ? 'Pulling Cloud Logs...' : `Pull & Parse ${PROVIDER_LABELS[cloudProvider]}`}
        </button>
      </div>

      {statusMsg && (
        <div style={{ padding: '10px 12px', borderRadius: '8px', background: 'rgba(16, 185, 129, 0.1)', border: '1px solid rgba(16, 185, 129, 0.35)', color: '#6ee7b7', fontSize: '0.83rem' }}>
          {statusMsg}
        </div>
      )}
      {errMsg && (
        <div style={{ padding: '10px 12px', borderRadius: '8px', background: 'rgba(244, 63, 94, 0.12)', border: '1px solid rgba(244, 63, 94, 0.35)', color: '#fda4af', fontSize: '0.83rem' }}>
          {errMsg}
        </div>
      )}
    </form>
  );
};
