import React, { useRef, useState } from 'react';
import { Cloud, FileKey2, Key, Lock, ShieldAlert, Terminal, Trash2, UploadCloud } from 'lucide-react';
import { api } from '../api';
import type { CaseDetail } from '../types';

interface RemoteAcquisitionPanelProps {
  mode: 'ssh' | 'cloud';
  llmModel: string;
  onCaseStarted: (caseId: string) => void;
  onInstantSnapshot: (snapshot: CaseDetail) => void;
}

export const RemoteAcquisitionPanel: React.FC<RemoteAcquisitionPanelProps> = ({
  mode,
  llmModel,
  onCaseStarted,
  onInstantSnapshot,
}) => {
  // SSH form state
  const [sshHost, setSshHost] = useState('');
  const [sshPort, setSshPort] = useState(22);
  const [sshUser, setSshUser] = useState('ubuntu');
  const [sshAuthType, setSshAuthType] = useState<'upload_key' | 'password' | 'private_key' | 'agent'>('upload_key');
  const [sshKeyFile, setSshKeyFile] = useState<File | null>(null);
  const [sshKeyDragOver, setSshKeyDragOver] = useState(false);
  const [sshKeyPassphrase, setSshKeyPassphrase] = useState('');
  const [sshPassword, setSshPassword] = useState('');
  const [sshPrivateKey, setSshPrivateKey] = useState('');
  const keyFileInputRef = useRef<HTMLInputElement | null>(null);
  const [sshProcs, setSshProcs] = useState(true);
  const [sshSockets, setSshSockets] = useState(true);
  const [sshLogs, setSshLogs] = useState(true);
  const [sshLogMinutes, setSshLogMinutes] = useState(15);
  const [sshCustomLog, setSshCustomLog] = useState('');
  const [sshAi, setSshAi] = useState(true);

  // Cloud form state
  const [cloudProvider, setCloudProvider] = useState<'aws' | 'azure'>('aws');
  const [awsRegion, setAwsRegion] = useState('us-east-1');
  const [awsAccessKey, setAwsAccessKey] = useState('');
  const [awsSecretKey, setAwsSecretKey] = useState('');
  const [awsSessionToken, setAwsSessionToken] = useState('');
  const [azureSubId, setAzureSubId] = useState('');
  const [azureAuthMode, setAzureAuthMode] = useState<'sp' | 'bearer'>('sp');
  const [azureTenantId, setAzureTenantId] = useState('');
  const [azureClientId, setAzureClientId] = useState('');
  const [azureClientSecret, setAzureClientSecret] = useState('');
  const [azureBearer, setAzureBearer] = useState('');
  const [cloudHours, setCloudHours] = useState(24);
  const [cloudMaxEvents, setCloudMaxEvents] = useState(50);
  const [cloudAi, setCloudAi] = useState(true);

  const [busy, setBusy] = useState(false);
  const [statusMsg, setStatusMsg] = useState('');
  const [errMsg, setErrMsg] = useState('');

  const handleSshCollect = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrMsg('');
    setStatusMsg('');
    if (sshAuthType === 'upload_key' && !sshKeyFile) {
      setErrMsg('Please upload an SSH private key file (or switch Auth Method).');
      return;
    }
    setBusy(true);
    try {
      const res =
        sshAuthType === 'upload_key' && sshKeyFile
          ? await api.collectRemoteSshWithKeyFile({
              host: sshHost,
              port: sshPort,
              username: sshUser,
              keyFile: sshKeyFile,
              keyPassphrase: sshKeyPassphrase || undefined,
              includeProcesses: sshProcs,
              includeSockets: sshSockets,
              includeLogs: sshLogs,
              logMinutes: sshLogMinutes,
              customLogPath: sshCustomLog.trim() || undefined,
              autoInvestigate: sshAi,
              llmModel,
            })
          : await api.collectRemoteSsh({
              host: sshHost,
              port: sshPort,
              username: sshUser,
              password: sshAuthType === 'password' ? sshPassword : undefined,
              private_key_pem: sshAuthType === 'private_key' ? sshPrivateKey : undefined,
              key_passphrase: sshAuthType === 'private_key' ? (sshKeyPassphrase || undefined) : undefined,
              include_processes: sshProcs,
              include_sockets: sshSockets,
              include_logs: sshLogs,
              log_minutes: sshLogMinutes,
              custom_log_path: sshCustomLog.trim() || undefined,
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
    try {
      const res = await api.collectCloudLogs({
        provider: cloudProvider,
        lookback_hours: cloudHours,
        max_events: cloudMaxEvents,
        auto_investigate: cloudAi,
        llm_model: llmModel,
        ...(cloudProvider === 'aws'
          ? {
              aws_access_key_id: awsAccessKey,
              aws_secret_access_key: awsSecretKey,
              aws_session_token: awsSessionToken || undefined,
              aws_region: awsRegion,
            }
          : {
              azure_subscription_id: azureSubId,
              azure_bearer_token: azureAuthMode === 'bearer' ? azureBearer : undefined,
              azure_tenant_id: azureAuthMode === 'sp' ? azureTenantId : undefined,
              azure_client_id: azureAuthMode === 'sp' ? azureClientId : undefined,
              azure_client_secret: azureAuthMode === 'sp' ? azureClientSecret : undefined,
            }),
      });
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
            Remote Host SSH Acquisition (Read-Only)
          </div>
          <span className="status-pill online">
            <Lock size={11} /> Temporary Keys Scrubbed &amp; Deleted Immediately After Collection
          </span>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: '2fr 90px 1.2fr 1.2fr', gap: '10px' }}>
          <div>
            <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Target Host / IP</label>
            <input className="input mono" required placeholder="e.g. 192.168.1.45 or web-01.local" value={sshHost} onChange={(e) => setSshHost(e.target.value)} />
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

        <div style={{ display: 'grid', gridTemplateColumns: '1fr 180px', gap: '10px', alignItems: 'end' }}>
          <div>
            <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>Optional Remote Log File Path</label>
            <input className="input mono" placeholder="Leave blank for /var/log/auth.log, secure, audit.log, journald, or macOS Unified Log" value={sshCustomLog} onChange={(e) => setSshCustomLog(e.target.value)} />
          </div>
          <div>
            <label style={{ display: 'block', fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '4px' }}>macOS Lookback (min)</label>
            <input className="input mono" type="number" min={5} max={180} value={sshLogMinutes} onChange={(e) => setSshLogMinutes(Number(e.target.value))} />
          </div>
        </div>

        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '16px', fontSize: '0.83rem' }}>
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', cursor: 'pointer' }}>
            <input type="checkbox" checked={sshProcs} onChange={(e) => setSshProcs(e.target.checked)} /> Running Processes (<code>ps</code>)
          </label>
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', cursor: 'pointer' }}>
            <input type="checkbox" checked={sshSockets} onChange={(e) => setSshSockets(e.target.checked)} /> Open Sockets (<code>lsof / ss</code>)
          </label>
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', cursor: 'pointer' }}>
            <input type="checkbox" checked={sshLogs} onChange={(e) => setSshLogs(e.target.checked)} /> OS Auth &amp; Audit Logs
          </label>
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', cursor: 'pointer' }}>
            <input type="checkbox" checked={sshAi} onChange={(e) => setSshAi(e.target.checked)} /> Run AI Correlation + SOAR
          </label>
        </div>

        <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            <Terminal size={14} /> {busy ? 'Connecting via SSH...' : 'Connect SSH & Collect Telemetry'}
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

  return (
    <form onSubmit={handleCloudCollect} style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontWeight: 700, fontSize: '0.94rem' }}>
          <Cloud size={16} color="#38bdf8" />
          Cloud Provider Telemetry Connector (AWS CloudTrail &amp; Azure Activity Logs)
        </div>
        <span className="status-pill warn">
          <ShieldAlert size={11} /> Explicit Outbound API Pull (Opt-In)
        </span>
      </div>

      <div style={{ display: 'flex', gap: '8px' }}>
        <button
          type="button"
          className={`btn btn-sm ${cloudProvider === 'aws' ? 'btn-primary' : ''}`}
          onClick={() => setCloudProvider('aws')}
        >
          AWS CloudTrail
        </button>
        <button
          type="button"
          className={`btn btn-sm ${cloudProvider === 'azure' ? 'btn-primary' : ''}`}
          onClick={() => setCloudProvider('azure')}
        >
          Microsoft Azure Activity Logs
        </button>
      </div>

      {cloudProvider === 'aws' ? (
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
      ) : (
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
          <Key size={14} /> {busy ? 'Pulling Cloud Logs...' : `Pull & Parse ${cloudProvider === 'aws' ? 'AWS CloudTrail' : 'Azure Logs'}`}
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
