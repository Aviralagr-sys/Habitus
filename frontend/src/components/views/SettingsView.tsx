import React, { useState, useEffect } from 'react';
import {
  Sliders,
  Database,
  Shield,
  Activity,
  HardDrive,
  RefreshCw,
  Download,
  CheckCircle2,
  AlertTriangle,
  Moon,
  Sun,
  Zap,
  Copy,
  Lock,
  Eye,
  EyeOff,
  Server,
  Clock,
  Sparkles,
  Layers,
  Users,
  Laptop,
} from 'lucide-react';
import { SESSION_KEY } from '../../services/api';
import { useAuth } from '../../hooks/useAuth';
import { useTheme } from '../../hooks/useTheme';
import { useTelemetry } from '../../hooks/useTelemetry';
import { telemetryApi, downloadCsv } from '../../services/api';
import type { SystemSettingsResponse, BackupResponse } from '../../types/api';

type SettingsTab = 'telemetry' | 'pipeline' | 'storage' | 'security' | 'peers' | 'appearance';

export const SettingsView: React.FC = () => {
  const { apiKey } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const { selectedDevice, devices, latestTelemetry, monitorStatus } = useTelemetry();

  const [activeTab, setActiveTab] = useState<SettingsTab>('telemetry');
  const [settings, setSettings] = useState<SystemSettingsResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [backupLoading, setBackupLoading] = useState(false);
  const [backupResult, setBackupResult] = useState<BackupResponse | null>(null);
  const [backupNote, setBackupNote] = useState('');
  const [peerError, setPeerError] = useState('');
  const [showKey, setShowKey] = useState(false);
  const [copiedKey, setCopiedKey] = useState(false);
  const [copiedCurl, setCopiedCurl] = useState(false);
  const [expandedDrawer, setExpandedDrawer] = useState<string | null>(null);

  interface AgentStartFlags {
    device_id?: string;
    interval_s?: number;
    flush_every?: number;
    keep_awake?: boolean;
    pid?: number;
  }

  const [agentStartFlags, setAgentStartFlags] = useState<AgentStartFlags | null>(null);
  const [agentStartFound, setAgentStartFound] = useState<boolean>(false);

  const toggleDrawer = (id: string) => {
    setExpandedDrawer(expandedDrawer === id ? null : id);
  };

  // Peer fleet state
  const [peers, setPeers] = useState<any[]>([]);
  const [peersLoading, setPeersLoading] = useState(false);
  const [newUsername, setNewUsername] = useState('');
  const [newDeviceId, setNewDeviceId] = useState('');
  const [bindHost, setBindHost] = useState('127.0.0.1');
  const [createdPeerData, setCreatedPeerData] = useState<{ key: string; device_id: string; command: string } | null>(null);
  const [peerSubmitting, setPeerSubmitting] = useState(false);
  const [copiedPeerCmd, setCopiedPeerCmd] = useState(false);
  const [copiedPeerKey, setCopiedPeerKey] = useState(false);

  const isSession = apiKey === SESSION_KEY;
  const activeDevice = devices.find((d) => d.device_id === selectedDevice) || devices[0];
  const activeHostName = activeDevice?.device_id || selectedDevice || 'No device';
  const targetDev = selectedDevice || activeHostName;

  const fetchAgentStart = React.useCallback(async () => {
    if (!apiKey) return;
    try {
      const devToQuery = targetDev && targetDev !== '*' ? targetDev : activeHostName;
      const res = await telemetryApi.getLogsSystem(apiKey, { device: devToQuery, limit: 500 });
      const events = res?.events || [];
      const match = events.find(
        (e) => e.name === 'agent_start' && e.device_id === devToQuery
      );
      if (match) {
        let details = (match as any).details;
        if (!details && typeof match.notes === 'string') {
          try {
            details = JSON.parse(match.notes);
          } catch {}
        }
        if (details?.notes && typeof details.notes === 'string' && details.notes.startsWith('{')) {
          try {
            const inner = JSON.parse(details.notes);
            details = { ...details, ...inner };
          } catch {}
        }
        if (details && typeof details === 'object') {
          setAgentStartFlags(details);
          setAgentStartFound(true);
          return;
        }
      }
      setAgentStartFlags(null);
      setAgentStartFound(false);
    } catch (err) {
      console.warn('Could not load agent_start events:', err);
      setAgentStartFlags(null);
      setAgentStartFound(false);
    }
  }, [apiKey, targetDev, activeHostName]);

  useEffect(() => {
    fetchAgentStart();
  }, [fetchAgentStart]);

  const keepAwakeStr: string = (agentStartFound && typeof agentStartFlags?.keep_awake === 'boolean')
    ? (agentStartFlags.keep_awake ? 'on' : 'off')
    : 'unknown';

  const intervalStr: string = (agentStartFound && agentStartFlags?.interval_s != null)
    ? `${agentStartFlags.interval_s}s`
    : 'unknown';

  const flushEveryStr: string = (agentStartFound && agentStartFlags?.flush_every != null)
    ? `${agentStartFlags.flush_every} samples`
    : 'unknown';

  const windowStr: string = (agentStartFound && agentStartFlags?.interval_s != null && agentStartFlags?.flush_every != null)
    ? `${Number(agentStartFlags.interval_s) * Number(agentStartFlags.flush_every)}s`
    : 'unknown';

  const fetchPeers = React.useCallback(async () => {
    if (!apiKey) return;
    try {
      setPeersLoading(true);
      const res = await telemetryApi.getPeers(apiKey);
      setPeers(res.peers || []);
    } catch (err) {
      console.warn('Could not load peers list:', err);
    } finally {
      setPeersLoading(false);
    }
  }, [apiKey]);

  useEffect(() => {
    if (activeTab === 'peers') {
      const t = setTimeout(() => {
        fetchPeers();
      }, 0);
      return () => clearTimeout(t);
    }
  }, [activeTab, fetchPeers]);

  const handleCreatePeer = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newUsername.trim() || !newDeviceId.trim() || !apiKey) return;
    if (!/^[A-Za-z0-9_.-]{1,64}$/.test(newUsername.trim()) || !/^[A-Za-z0-9_.-]{1,64}$/.test(newDeviceId.trim())) {
      setPeerError('Username and device ID may only contain letters, numbers, dot, dash and underscore (max 64).');
      return;
    }
    setPeerError('');
    setPeerSubmitting(true);
    try {
      const res = await telemetryApi.createPeer(apiKey, {
        username: newUsername.trim(),
        device_id: newDeviceId.trim(),
      });
      const cmd = `telemetry-agent --server http://${bindHost.trim() || '127.0.0.1'}:8765 --key ${res.device_key} --device-id ${res.device_id} --interval 15 --flush-every 4`;
      setCreatedPeerData({
        key: res.device_key,
        device_id: res.device_id,
        command: cmd,
      });
      setNewUsername('');
      setNewDeviceId('');
      fetchPeers();
    } catch (err) {
      setPeerError(`Could not create the key: ${err instanceof Error ? err.message : err}`);
    } finally {
      setPeerSubmitting(false);
    }
  };

  useEffect(() => {
    let mounted = true;
    const fetchSettings = async () => {
      if (!apiKey) return;
      try {
        setLoading(true);
        const data = await telemetryApi.getSettings(apiKey);
        if (mounted) setSettings(data);
      } catch (err) {
        console.warn('Could not load /api/settings; using baseline configuration defaults:', err);
      } finally {
        if (mounted) setLoading(false);
      }
    };

    fetchSettings();
    return () => {
      mounted = false;
    };
  }, [apiKey]);

  const handleCreateBackup = async () => {
    if (!apiKey) return;
    try {
      setBackupLoading(true);
      setBackupNote('');
      const res = await telemetryApi.triggerBackup(apiKey);
      setBackupResult(res);
      setBackupNote(`Snapshot saved: ${res.backup_file} (${res.size_mb} MB)`);
      const updated = await telemetryApi.getSettings(apiKey);
      setSettings(updated);
    } catch (err) {
      console.error('Online database backup failed:', err);
      setBackupNote('Snapshot failed. Check that the server is running and the key is valid.');
    } finally {
      setBackupLoading(false);
    }
  };

  const handleCopyKey = () => {
    if (!apiKey) return;
    if (apiKey === SESSION_KEY) return;
    navigator.clipboard.writeText(apiKey);
    setCopiedKey(true);
    setTimeout(() => setCopiedKey(false), 2000);
  };

  const agentS = Math.round((agentStartFound && agentStartFlags?.interval_s != null ? Number(agentStartFlags.interval_s) : latestTelemetry?.interval_s) || 15); // what the running agent really uses
  const agentFlush = agentStartFound && agentStartFlags?.flush_every != null ? Number(agentStartFlags.flush_every) : 4;
  const handleCopyAgentCmd = () => {
    const cmd = `telemetry-agent --server http://localhost:8765 --key-file device_key.txt --device-id ${activeHostName} --interval ${agentS} --flush-every ${agentFlush}`;
    navigator.clipboard.writeText(cmd);
    setCopiedCurl(true);
    setTimeout(() => setCopiedCurl(false), 2000);
  };

  return (
    <div className="w-full max-w-5xl mx-auto px-6 py-12 md:py-16 space-y-12 animate-fade-in">
      {/* Hero Section - Open, Light & Elegant, identical to Diagnostics and Events */}
      <section className="flex flex-col md:flex-row items-start md:items-center justify-between gap-8 pb-10 border-b border-[var(--ln)]">
        <div className="space-y-3 max-w-2xl">
          <div className="flex items-center gap-2.5 mb-1">
            <span className="px-3 py-1 text-[11px] font-mono uppercase tracking-wider rounded-full border border-cyan-500/40 bg-cyan-500/10 text-cyan-300 font-semibold">
              HABITUS
            </span>
            <span className="text-xs font-mono text-[var(--mu)]">
              Device: {activeHostName}
            </span>
          </div>

          <h1 className="font-light text-[clamp(32px,5vw,56px)] leading-[1.05] tracking-[-0.035em] text-[var(--tx)] sora">
            Settings
          </h1>

          <p className="text-[var(--tx)] text-lg leading-relaxed">
            How {activeDevice ? activeHostName : 'your device'} is sampled, how alerts are judged, where the data is kept and who can reach it.
          </p>

          <p className="text-sm text-[var(--mu)]">
            Collection, baselines and alert limits, storage and backups, access, devices and appearance.
          </p>
        </div>

        {/* Operational Status Card & Action Buttons (Matches Diagnostics Hero Widget!) */}
        <div className="flex flex-col sm:flex-row items-end sm:items-center gap-4 flex-none">
          <div className="flex items-center gap-3.5 px-4 py-3 rounded-[20px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-md">
            <div className="w-10 h-10 rounded-full border border-[var(--sig)]/40 bg-[var(--sig)]/10 flex items-center justify-center text-[var(--sig)] flex-none">
              <Shield className="w-5 h-5 text-[var(--sig)]" />
            </div>
            <div>
              <span className="text-[11px] text-[var(--mu)] block">Alert monitor</span>
              <span className="text-xs font-semibold text-[var(--tx)]">
                {!monitorStatus ? 'Status unavailable' : monitorStatus.running ? 'Running' : 'Not running'}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <button
              type="button"
              onClick={async () => {
                if (!apiKey) return;
                try {
                  setLoading(true);
                  const data = await telemetryApi.getSettings(apiKey);
                  setSettings(data);
                  await fetchAgentStart();
                } catch (err) {
                  console.error('Failed to reload settings:', err);
                } finally {
                  setLoading(false);
                }
              }}
              disabled={loading || !apiKey}
              className="flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-full border border-[var(--ln)] bg-[var(--gl)] text-[var(--tx)] hover:border-[var(--tx)] shadow-sm backdrop-blur-md transition-all disabled:opacity-50 cursor-pointer"
              title="Refresh telemetry and pipeline settings"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
              <span>{loading ? 'Refreshing...' : 'Refresh'}</span>
            </button>

            <button
              type="button"
              onClick={handleCreateBackup}
              disabled={backupLoading || !apiKey}
              className="flex items-center gap-2 px-5 py-2 text-xs font-medium rounded-full bg-[var(--tx)] text-[var(--bg)] hover:opacity-90 shadow-sm transition-all disabled:opacity-50 cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${backupLoading ? 'animate-spin' : ''}`} />
              <span>{backupLoading ? 'Backing Up...' : 'Create DB Snapshot'}</span>
            </button>
            {backupNote && <span role="status" className="text-xs text-[var(--mu)] self-center">{backupNote}</span>}
          </div>
        </div>
      </section>

      {/* Filter / Navigation Pill Segment - Matches Diagnostics "All findings (4)" */}
      <div className="flex items-center justify-between gap-4 flex-wrap">
        <div className="inline-flex p-1 rounded-full border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-md overflow-x-auto max-w-full">
          {[
            { id: 'telemetry', label: 'Collection', icon: Activity },
            { id: 'pipeline', label: 'Baselines & alerts', icon: Sliders },
            { id: 'storage', label: 'Storage & backups', icon: Database },
            { id: 'security', label: 'Access', icon: Shield },
            { id: 'peers', label: 'Devices & keys', icon: Users },
            { id: 'appearance', label: 'Appearance', icon: Sparkles },
          ].map((tab) => {
            const Icon = tab.icon;
            const isActive = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id as SettingsTab)}
                className={`px-4 py-1.5 rounded-full text-xs font-medium transition-colors border-none cursor-pointer whitespace-nowrap flex items-center gap-2 ${
                  isActive
                    ? 'bg-[var(--tx)] text-[var(--bg)] font-semibold shadow-sm'
                    : 'text-[var(--mu)] bg-transparent hover:text-[var(--tx)]'
                }`}
              >
                <Icon className={`w-3.5 h-3.5 ${isActive ? 'text-[var(--bg)]' : 'text-[var(--mu)]'}`} />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>

        <span className="text-xs text-[var(--mu)] hidden sm:inline">
          {activeDevice ? `Showing ${activeHostName}` : 'No device has reported yet'}
        </span>
      </div>

      {/* TAB 1: COLLECTION */}
      {activeTab === 'telemetry' && (
        <div className="space-y-8">
          {/* Hairline Policy Findings List - Exact Diagnostics List Language */}
          <div className="divide-y divide-[var(--ln)] border-y border-[var(--ln)]">
            <div 
              onClick={() => toggleDrawer('cadence')}
              className="py-5 px-3 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 transition-colors hover:bg-[var(--gl)]/30 cursor-pointer"
            >
              <div className="flex items-center gap-3">
                <span className="w-8 h-8 rounded-full border border-[var(--sig)]/40 bg-[var(--sig)]/10 flex items-center justify-center text-[var(--sig)] flex-none">
                  <CheckCircle2 className="w-4 h-4" />
                </span>
                <div>
                  <h3 className="text-base font-normal text-[var(--tx)] sora">
                    {intervalStr !== 'unknown' ? `Sampling every ${intervalStr}` : 'Collection cadence not reported'}
                  </h3>
                  <p className="text-xs text-[var(--mu)]">
                    {intervalStr !== 'unknown' ? `${intervalStr} sampling cadence` : 'Cadence unknown'} · {flushEveryStr !== 'unknown' ? `${flushEveryStr} batch flush window` : 'Flush window unknown'}
                  </p>
                </div>
              </div>
              <div className="flex items-center gap-3 flex-none self-end sm:self-center font-mono text-xs text-[var(--tx)]">
                <span>{intervalStr !== 'unknown' && windowStr !== 'unknown' ? `${intervalStr} / ${windowStr}` : 'unknown'}</span>
                <span className={`transition-transform text-[var(--mu)] ${expandedDrawer === 'cadence' ? 'rotate-180' : ''}`}>▾</span>
              </div>
            </div>
            {expandedDrawer === 'cadence' && (
              <div className="px-14 py-4 bg-[var(--gl)]/20 text-xs text-[var(--tx)] space-y-1">
                <p><strong>Sampling Cadence:</strong> Agent samples local kernel statistics via psutil ({intervalStr !== 'unknown' ? `every ${intervalStr}` : 'interval unknown'}).</p>
                <p className="text-[var(--mu)]">Batches are queued and shipped to the Habitus server ({flushEveryStr !== 'unknown' ? `every ${flushEveryStr}` : 'batch size unknown'}{windowStr !== 'unknown' ? `, ${windowStr} window` : ''}).</p>
              </div>
            )}

            <div 
              onClick={() => toggleDrawer('spool')}
              className="py-5 px-3 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 transition-colors hover:bg-[var(--gl)]/30 cursor-pointer"
            >
              <div className="flex items-center gap-3">
                <span className="w-8 h-8 rounded-full border border-[var(--sig)]/40 bg-[var(--sig)]/10 flex items-center justify-center text-[var(--sig)] flex-none">
                  <CheckCircle2 className="w-4 h-4" />
                </span>
                <div>
                  <h3 className="text-base font-normal text-[var(--tx)] sora">
                    Agent offline spool
                  </h3>
                  <p className="text-xs text-[var(--mu)]">
                    Samples queue on the laptop while the server is unreachable; the agent warns at 50,000 queued
                  </p>
                </div>
              </div>
              <div className="flex items-center gap-3 flex-none self-end sm:self-center font-mono text-xs text-[var(--tx)]">
                <span>warns at 50k</span>
                <span className={`transition-transform text-[var(--mu)] ${expandedDrawer === 'spool' ? 'rotate-180' : ''}`}>▾</span>
              </div>
            </div>
            {expandedDrawer === 'spool' && (
              <div className="px-14 py-4 bg-[var(--gl)]/20 text-xs text-[var(--tx)] space-y-1">
                <p><strong>Spool Buffer:</strong> In case of server downtime or network disconnects, records buffer into SQLite locally.</p>
                <p className="text-[var(--mu)]">There is no size cap: the agent never deletes queued samples, and sends a spool_backlog event once 50,000 are waiting.</p>
              </div>
            )}

            <div 
              onClick={() => toggleDrawer('awake')}
              className="py-5 px-3 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 transition-colors hover:bg-[var(--gl)]/30 cursor-pointer"
            >
              <div className="flex items-center gap-3">
                <span className={`w-8 h-8 rounded-full border flex items-center justify-center flex-none ${
                  keepAwakeStr === 'on'
                    ? 'border-[var(--sig)]/40 bg-[var(--sig)]/10 text-[var(--sig)]'
                    : keepAwakeStr === 'off'
                    ? 'border-amber-500/40 bg-amber-500/10 text-amber-400'
                    : 'border-slate-500/40 bg-slate-500/10 text-slate-400'
                }`}>
                  <CheckCircle2 className="w-4 h-4" />
                </span>
                <div>
                  <h3 className="text-base font-normal text-[var(--tx)] sora">
                    Windows Modern Standby keep-awake assertion {keepAwakeStr === 'on' ? 'active' : keepAwakeStr === 'off' ? 'inactive' : 'unknown'}
                  </h3>
                  <p className="text-xs text-[var(--mu)]">
                    {keepAwakeStr === 'on'
                      ? 'High confidence · ES_CONTINUOUS | ES_SYSTEM_REQUIRED asserted'
                      : keepAwakeStr === 'off'
                      ? 'ES_CONTINUOUS inactive · system allows modern standby'
                      : 'No agent_start telemetry event recorded for device'}
                  </p>
                </div>
              </div>
              <div className="flex items-center gap-3 flex-none self-end sm:self-center font-mono text-xs text-[var(--tx)]">
                <span className="capitalize">{keepAwakeStr}</span>
                <span className={`transition-transform text-[var(--mu)] ${expandedDrawer === 'awake' ? 'rotate-180' : ''}`}>▾</span>
              </div>
            </div>
            {expandedDrawer === 'awake' && (
              <div className="px-14 py-4 bg-[var(--gl)]/20 text-xs text-[var(--tx)] space-y-1">
                <p><strong>Thread Lock:</strong> Overcomes Modern Standby (Event ID 506) collection gaps without changing global system power policies.</p>
                <p className="text-[var(--mu)]">State for {activeHostName}: <strong>{keepAwakeStr}</strong> (from latest agent_start event).</p>
              </div>
            )}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-8 items-stretch">
          {/* Card 1: Collection Cadence & Spooling */}
          <div className="rounded-[24px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-md p-8 shadow-sm flex flex-col justify-between space-y-6">
            <div className="space-y-5">
              <div className="flex items-center justify-between">
                <div>
                  <h2 className="text-lg font-normal text-[var(--tx)] flex items-center gap-2 sora">
                    <Clock className="w-4 h-4 text-[var(--sig)]" />
                    <span>Collection cadence</span>
                  </h2>
                  <p className="text-xs text-[var(--mu)] mt-1">
                    How often the agent samples, and what it does while the server is away.
                  </p>
                </div>
                <span
                  className={`px-2.5 py-1 text-[11px] font-mono rounded-full border font-medium ${
                    latestTelemetry?.status === 'online'
                      ? 'bg-emerald-500/10 border-emerald-500/40 text-emerald-400'
                      : 'bg-amber-500/10 border-amber-500/40 text-amber-400'
                  }`}
                >
                  {latestTelemetry?.status === 'online' ? 'Reporting' : 'Not reporting'}
                </span>
              </div>

              <div className="divide-y divide-[var(--ln)] border-y border-[var(--ln)] text-xs">
                <div className="flex items-center justify-between py-3">
                  <span className="text-[var(--mu)]">Sampling Cadence</span>
                  <span className="font-mono font-medium text-[var(--tx)]">
                    {intervalStr !== 'unknown' ? `${intervalStr} (${Math.round(60 / (agentStartFlags?.interval_s || 15))} raw / min)` : 'unknown'}
                  </span>
                </div>
                <div className="flex items-center justify-between py-3">
                  <span className="text-[var(--mu)]">Alert monitor</span>
                  <span className="font-mono font-medium text-[var(--tx)]">
                    {!monitorStatus ? 'unavailable' : monitorStatus.running ? 'running' : 'not running'}
                  </span>
                </div>
                <div className="flex items-center justify-between py-3">
                  <span className="text-[var(--mu)]">Supervisor</span>
                  <span className="font-mono font-medium text-[var(--tx)]">checks every 30 s, restarts with back-off</span>
                </div>
                <div className="flex items-center justify-between py-3">
                  <span className="text-[var(--mu)]">Batch Shipment Size</span>
                  <span className="font-mono font-medium text-[var(--tx)]">
                    {flushEveryStr !== 'unknown' ? `${flushEveryStr} (${windowStr} flush window)` : 'unknown'}
                  </span>
                </div>
                <div className="flex items-center justify-between py-3">
                  <span className="text-[var(--mu)]">Local SQLite spool</span>
                  <span className="font-mono font-medium text-[var(--tx)]">warns at 50,000 queued, never drops</span>
                </div>
                <div className="flex items-center justify-between py-3">
                  <span className="text-[var(--mu)]">Sleep Drift Detection</span>
                  <span className="font-mono font-medium text-[var(--tx)]">&gt; 60s monotonic slip threshold</span>
                </div>
              </div>
            </div>

            <div>
              <span className="text-[10.5px] font-mono text-[var(--mu)] uppercase tracking-wider block mb-2 font-semibold">
                RECOMMENDED AGENT STARTUP COMMAND
              </span>
              <p className="text-[11px] text-[var(--mu)] mb-2 leading-relaxed">
                Put a device key in <code className="font-mono text-[var(--tx)]">device_key.txt</code> first (Account page, or Devices &amp; keys here). A device key can only send data; it cannot read anything back.
              </p>
              <div className="relative rounded-2xl bg-[var(--gl)]/60 border border-[var(--ln)] p-4 pr-12 font-mono text-xs text-[var(--tx)] shadow-inner">
                <div className="break-all select-all">
                  telemetry-agent --server http://localhost:8765 --key-file device_key.txt --device-id {activeHostName} --interval {agentS} --flush-every {agentFlush}
                </div>
                <button
                  type="button"
                  onClick={handleCopyAgentCmd}
                  className="absolute top-3 right-3 p-1.5 rounded-lg border border-[var(--ln)] bg-[var(--gl)] text-[var(--mu)] hover:text-[var(--tx)] transition-colors cursor-pointer"
                  title="Copy command"
                >
                  {copiedCurl ? <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                </button>
              </div>
            </div>
          </div>

          {/* Card 2: Windows Power & Standby Policy */}
          <div className="rounded-[24px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-md p-8 shadow-sm space-y-6 flex flex-col justify-between">
            <div className="space-y-4">
              <div className="flex items-center justify-between">
                <div>
                  <h2 className="text-lg font-normal text-[var(--tx)] flex items-center gap-2 sora">
                    <Zap className="w-4 h-4 text-amber-400" />
                    <span>Power & standby policy</span>
                  </h2>
                  <p className="text-xs text-[var(--mu)] mt-1">
                    Mitigate Modern Standby collection gaps without altering power plans.
                  </p>
                </div>
                <span className="px-2.5 py-1 text-[10.5px] font-mono rounded-full bg-cyan-500/10 border border-cyan-500/40 text-cyan-300 font-medium">
                  SetThreadExecutionState
                </span>
              </div>

              <p className="text-xs text-[var(--mu)] leading-relaxed">
                Windows Modern Standby (Event ID 506) is the leading cause of collection gaps. The agent supports opt-in thread execution assertion without modifying system power plans:
              </p>

              {/* Subcard 1: Keep Awake */}
              <div className="p-5 rounded-2xl border border-[var(--ln)] bg-[var(--gl)]/40 flex items-center justify-between gap-4">
                <div>
                  <span className="text-xs font-semibold text-[var(--tx)] block">
                    Opt-in Keep Awake (`--keep-awake`)
                  </span>
                  <p className="text-[11px] text-[var(--mu)] mt-0.5">
                    Asserts ES_CONTINUOUS | ES_SYSTEM_REQUIRED on Windows
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <span
                    className={`px-3 py-1 font-mono text-xs uppercase tracking-wider rounded-full border font-semibold ${
                      keepAwakeStr === 'on'
                        ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-400'
                        : keepAwakeStr === 'off'
                        ? 'border-amber-500/40 bg-amber-500/10 text-amber-400'
                        : 'border-slate-500/40 bg-slate-500/10 text-slate-400'
                    }`}
                  >
                    {keepAwakeStr}
                  </span>
                </div>
              </div>

              {/* Subcard 2: Watchdog Supervision Safeguard */}
              <div className="p-5 rounded-2xl border border-[var(--ln)] bg-[var(--gl)]/40 text-xs space-y-2">
                <div className="flex items-center gap-2 text-[var(--tx)] font-medium">
                  <Shield className="w-3.5 h-3.5 text-[var(--sig)]" />
                  <span>Service supervision</span>
                </div>
                <p className="text-[11px] text-[var(--mu)] leading-relaxed">
                  The server, agent, alert monitor and the activity and security samplers run under one windowless supervisor. It checks them every 30 seconds. A stopped job is restarted at once, then after 15 s, doubling up to 15 minutes if it keeps failing. A job started before an update keeps the old code until it is restarted.
                </p>
              </div>
            </div>
          </div>
        </div>
      </div>
    )}

      {/* TAB 2: BASELINES & ALERT LIMITS */}
      {activeTab === 'pipeline' && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-8 items-stretch">
          <div className="rounded-[24px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-md p-8 shadow-sm space-y-5">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-lg font-normal text-[var(--tx)] flex items-center gap-2 sora">
                  <Sliders className="w-4 h-4 text-[var(--sig)]" />
                  <span>Daily baseline (SARIMA)</span>
                </h2>
                <p className="text-xs text-[var(--mu)] mt-1">
                  How much history the daily model has, and when it switches on. Until then a simpler hourly baseline is used.
                </p>
              </div>
              <span className="px-2.5 py-1 text-[10.5px] font-mono rounded-full bg-cyan-500/10 border border-cyan-500/40 text-cyan-300 font-semibold">
                {settings?.pipeline ? (settings.pipeline.state === 'seasonal_daily' ? 'daily cycle' : settings.pipeline.state === 'fallback_only' ? 'hourly baseline' : settings.pipeline.state) : 'unknown'}
              </span>
            </div>

            <div className="p-5 rounded-2xl border border-[var(--ln)] bg-[var(--gl)]/40 space-y-3">
              <div className="flex justify-between items-center text-xs">
                <span className="text-[var(--mu)]">Valid Non-Empty 5-Min Bins</span>
                <span className="font-mono font-bold text-[var(--tx)]">
                  {settings?.pipeline ? `${settings.pipeline.valid_bins} / ${settings.pipeline.min_obs_daily} bins` : '—'}
                </span>
              </div>
              <div className="w-full bg-[var(--ln)] h-2 rounded-full overflow-hidden">
                <div
                  className="bg-[var(--sig)] h-2 rounded-full transition-all duration-500"
                  style={{ width: `${settings?.pipeline ? Math.min(100, (settings.pipeline.valid_bins / settings.pipeline.min_obs_daily) * 100) : 0}%` }}
                />
              </div>
              <div className="flex justify-between items-center text-[11px] text-[var(--mu)] font-mono">
                <span>Progress: {settings?.pipeline ? Math.min(100, (settings.pipeline.valid_bins / settings.pipeline.min_obs_daily) * 100).toFixed(1) : '—'}%</span>
                <span>{settings?.pipeline ? `${settings.pipeline.hours_until_seasonal_daily}h until the daily cycle` : '—'}</span>
              </div>
            </div>

            <div className="divide-y divide-[var(--ln)] border-y border-[var(--ln)] text-xs">
              <div className="flex items-center justify-between py-2.5">
                <span className="text-[var(--mu)]">Daily seasonal period</span>
                <span className="font-mono font-medium text-[var(--tx)]">288 bins (24 hours)</span>
              </div>
              <div className="flex items-center justify-between py-2.5">
                <span className="text-[var(--mu)]">Weekly seasonal period</span>
                <span className="font-mono font-medium text-[var(--tx)]">2,016 bins (7 days / 14d unlock)</span>
              </div>
              <div className="flex items-center justify-between py-2.5">
                <span className="text-[var(--mu)]">Short Gap Interpolation Cap</span>
                <span className="font-mono font-medium text-[var(--tx)]">&le; 15 minutes (max 3 bins)</span>
              </div>
              <div className="flex items-center justify-between py-2.5">
                <span className="text-[var(--mu)]">Outage Retained Gaps (&gt; 15 min)</span>
                <span className="font-mono font-medium text-amber-400">Preserved as NaNs (never zero-filled)</span>
              </div>
            </div>
          </div>

          <div className="rounded-[24px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-md p-8 shadow-sm space-y-5">
            <div>
              <h2 className="text-lg font-normal text-[var(--tx)] flex items-center gap-2 sora">
                <Shield className="w-4 h-4 text-emerald-400" />
                <span>Alert limits</span>
              </h2>
              <p className="text-xs text-[var(--mu)] mt-1">
                How "unusual" is measured, and how many alerts one day can raise.
              </p>
            </div>

            <div className="p-5 rounded-2xl border border-[var(--ln)] bg-[var(--gl)]/40 space-y-2">
              <span className="text-xs font-semibold text-[var(--tx)] block">
                How unusual is measured
              </span>
              <p className="text-[11px] text-[var(--sig)] font-mono">
                &sigma;_robust = 1.4826 &times; median(|e - median(e)|)
              </p>
              <p className="text-[11px] text-[var(--mu)] leading-relaxed">
                Uses the median absolute deviation, so one big burst cannot inflate the yardstick it is judged against.
              </p>
            </div>

            <div className="p-5 rounded-2xl border border-[var(--ln)] bg-[var(--gl)]/40 space-y-2">
              <span className="text-xs font-semibold text-[var(--tx)] block">
                Alert Fatigue Rate Limiting
              </span>
              <div className="flex items-center justify-between text-xs">
                <span className="text-[var(--mu)]">Daily Alert Budget</span>
                <span className="font-mono font-bold text-[var(--tx)]">{settings?.pipeline?.max_daily_alerts ?? 2} / 24 h</span>
              </div>
              <p className="text-[11px] text-[var(--mu)] leading-relaxed">
                Further high model scores that day are still recorded, but only as log entries, so they do not interrupt you.
              </p>
            </div>

            <div className="p-5 rounded-2xl border border-[var(--ln)] bg-[var(--gl)]/40 space-y-2">
              <span className="text-xs font-semibold text-[var(--tx)] block">Live spike detector</span>
              <p className="text-[11px] text-[var(--mu)] leading-relaxed">
                Runs on every monitor check. A reading is compared with this device&apos;s own last 6 hours (median and MAD), not with a fixed limit. It must clear a floor, a rise, a ratio and a robust z-score, and hold for several samples. During the first ~10 minutes of a new device only a hard ceiling can alert. The limits for each metric are under Security, Configuration.
              </p>
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: STORAGE & SNAPSHOT BACKUPS */}
      {activeTab === 'storage' && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-8 items-stretch">
          <div className="rounded-[24px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-md p-8 shadow-sm space-y-5">
            <div>
              <h2 className="text-lg font-normal text-[var(--tx)] flex items-center gap-2 sora">
                <Database className="w-4 h-4 text-[var(--sig)]" />
                <span>Database</span>
              </h2>
              <p className="text-xs text-[var(--mu)] mt-1">
                Where this server keeps what the agents send.
              </p>
            </div>

            <div className="divide-y divide-[var(--ln)] border-y border-[var(--ln)] text-xs">
              <div className="flex items-center justify-between py-3">
                <span className="text-[var(--mu)]">Database Path</span>
                <span className="font-mono font-medium text-[var(--tx)]">
                  {settings?.database?.path || 'server_data/telemetry.db'}
                </span>
              </div>
              <div className="flex items-center justify-between py-3">
                <span className="text-[var(--mu)]">Total Accumulated Samples</span>
                <span className="font-mono font-bold text-[var(--sig)]">
                  {settings?.database?.samples_count != null ? settings.database.samples_count.toLocaleString() : '—'} samples
                </span>
              </div>
              <div className="flex items-center justify-between py-3">
                <span className="text-[var(--mu)]">Database Disk Footprint</span>
                <span className="font-mono font-medium text-[var(--tx)]">
                  {settings?.database?.size_mb != null ? settings.database.size_mb : '—'} MB
                </span>
              </div>
              <div className="flex items-center justify-between py-3">
                <span className="text-[var(--mu)]">Journal Mode</span>
                <span className="font-mono font-medium text-[var(--tx)]">WAL (Write-Ahead Logging)</span>
              </div>
              <div className="flex items-center justify-between py-3">
                <span className="text-[var(--mu)]">Devices and time span</span>
                <span className="font-mono font-medium text-[var(--tx)]">
                  {settings?.database ? `${settings.database.devices_count} device${settings.database.devices_count === 1 ? '' : 's'}${settings.database.min_ts ? ` · ${settings.database.min_ts.slice(0, 10)} to ${(settings.database.max_ts || '').slice(0, 10)}` : ''}` : '—'}
                </span>
              </div>
            </div>

            <div className="pt-2 flex items-center gap-3">
              <a
                href="/api/export.csv"
                onClick={(e) => { e.preventDefault(); void downloadCsv('/api/export.csv', apiKey, 'habitus-dataset.csv'); }}
                className="flex items-center gap-2 px-4 py-2 rounded-full border border-[var(--ln)] bg-[var(--gl)] text-xs font-medium text-[var(--tx)] hover:border-[var(--tx)] transition-colors shadow-sm"
              >
                <Download className="w-3.5 h-3.5 text-[var(--sig)]" />
                <span>Export Dataset (.CSV)</span>
              </a>
            </div>
          </div>

          <div className="rounded-[24px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-md p-8 shadow-sm space-y-5 flex flex-col justify-between">
            <div className="space-y-4">
              <div>
                <h2 className="text-lg font-normal text-[var(--tx)] flex items-center gap-2 sora">
                  <HardDrive className="w-4 h-4 text-emerald-400" />
                  <span>Online backups</span>
                </h2>
                <p className="text-xs text-[var(--mu)] mt-1">
                  A copy of the telemetry and context databases, taken while data keeps arriving.
                </p>
              </div>

              <p className="text-xs text-[var(--mu)] leading-relaxed">
                Online backups execute safely via SQLite's streaming backup API (<code className="px-1.5 py-0.5 rounded bg-[var(--gl)] border border-[var(--ln)] font-mono text-[10.5px] text-[var(--tx)]">sqlite3_backup</code>). The database remains unlocked and collection proceeds uninterrupted without locking out the live agent.
              </p>

              <button
                type="button"
                onClick={handleCreateBackup}
                disabled={backupLoading || !apiKey}
                className="w-full py-2.5 px-4 rounded-full font-medium text-xs bg-[var(--tx)] text-[var(--bg)] hover:opacity-90 flex items-center justify-center gap-2 shadow-sm transition-all disabled:opacity-50 cursor-pointer"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${backupLoading ? 'animate-spin' : ''}`} />
                <span>{backupLoading ? 'Backing up...' : 'Back up now'}</span>
              </button>

              {backupResult && (
                <div className="p-4 rounded-2xl border border-emerald-500/40 bg-emerald-500/10 text-xs space-y-1.5">
                  <div className="flex items-center gap-2 text-emerald-400 font-semibold">
                    <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                    <span>Backup Created Successfully</span>
                  </div>
                  <p className="font-mono text-[11px] text-emerald-300">
                    File: {backupResult.backup_file} ({backupResult.size_mb} MB)
                  </p>
                  <p className="text-[10px] text-[var(--mu)]">
                    Location: <code className="font-mono text-[var(--tx)]">server_data/backups/{backupResult.backup_file}</code>
                  </p>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: ACCESS */}
      {activeTab === 'security' && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-8 items-stretch">
          <div className="rounded-[24px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-md p-8 shadow-sm space-y-5">
            <div>
              <h2 className="text-lg font-normal text-[var(--tx)] flex items-center gap-2 sora">
                <Lock className="w-4 h-4 text-[var(--sig)]" />
                <span>Who can sign in</span>
              </h2>
              <p className="text-xs text-[var(--mu)] mt-1">
                Accounts, device keys and the admin key.
              </p>
            </div>

            <p className="text-xs text-[var(--mu)] leading-relaxed">
              Every request must carry a signed-in session, a device key (a computer sending data; it cannot read anything) or the admin key. An account sees only its own devices and data.
            </p>

            <div className="space-y-2">
              <label className="text-[10.5px] font-mono text-[var(--mu)] uppercase tracking-wider block font-semibold">
                This browser is using
              </label>
              <div className="flex items-center gap-2">
                <div className="flex-1 p-3 bg-[var(--gl)]/60 border border-[var(--ln)] rounded-2xl font-mono text-xs text-[var(--tx)] truncate shadow-inner">
                  {apiKey === SESSION_KEY ? 'Your account session (make device keys on the Account page)' : showKey ? (apiKey || 'No key loaded') : (apiKey ? '••••••••••••••••••••••••' : 'No key loaded')}
                </div>
                <button
                  type="button"
                  onClick={() => setShowKey(!showKey)}
                  className="p-3 bg-[var(--gl)] border border-[var(--ln)] rounded-2xl text-[var(--mu)] hover:text-[var(--tx)] transition-colors cursor-pointer"
                  title={showKey ? 'Hide key' : 'Show key'}
                >
                  {showKey ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
                <button
                  type="button"
                  onClick={handleCopyKey}
                  className="p-3 bg-[var(--gl)] border border-[var(--ln)] rounded-2xl text-[var(--mu)] hover:text-[var(--tx)] transition-colors cursor-pointer"
                  title="Copy API Key"
                >
                  {copiedKey ? <CheckCircle2 className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
                </button>
              </div>
            </div>

            <div className="p-5 rounded-2xl border border-[var(--ln)] bg-[var(--gl)]/40 text-xs space-y-1.5">
              <span className="font-semibold text-[var(--tx)] block">Where the keys live</span>
              <p className="text-[11px] text-[var(--mu)] leading-relaxed">
                The admin key is stored in <code className="font-mono text-[10.5px] text-[var(--sig)]">server_data/api_key.txt</code> on the machine that runs the server. To change it, replace the file's contents and restart the services; every browser and agent using the old key must then be updated. Account passwords are stored as scrypt hashes, and a device key can be revoked on its own on the Account page.
              </p>
            </div>
          </div>

          <div className="rounded-[24px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-md p-8 shadow-sm space-y-5">
            <div>
              <h2 className="text-lg font-normal text-[var(--tx)] flex items-center gap-2 sora">
                <Server className="w-4 h-4 text-emerald-400" />
                <span>Network and limits</span>
              </h2>
              <p className="text-xs text-[var(--mu)] mt-1">
                Who can reach the server, and what it accepts.
              </p>
            </div>

            <div className="divide-y divide-[var(--ln)] border-y border-[var(--ln)] text-xs">
              <div className="flex items-center justify-between py-3">
                <span className="text-[var(--mu)]">Default listening address</span>
                <span className="font-mono font-medium text-[var(--tx)]">127.0.0.1 (this computer only)</span>
              </div>
              <div className="flex items-center justify-between py-3">
                <span className="text-[var(--mu)]">Inbound Batch Size Limit</span>
                <span className="font-mono font-medium text-[var(--tx)]">&le; 1,000 samples / request</span>
              </div>
              <div className="flex items-center justify-between py-3">
                <span className="text-[var(--mu)]">Device ID Filter Pattern</span>
                <span className="font-mono font-medium text-[var(--tx)]">^[a-zA-Z0-9_\-\.]+$</span>
              </div>
              <div className="flex items-center justify-between py-3">
                <span className="text-[var(--mu)]">Multi-Device LAN Mode</span>
                <span className="font-mono text-[11px] text-[var(--sig)]">Supported via --host 0.0.0.0</span>
              </div>
            </div>

            <div className="p-5 rounded-2xl border border-amber-500/30 bg-amber-500/10 text-xs space-y-1.5">
              <div className="flex items-center gap-2 text-amber-400 font-semibold">
                <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
                <span>Before connecting another computer</span>
              </div>
              <p className="text-[11px] text-amber-300/90 leading-relaxed">
                Other computers can only reach the server if it listens beyond 127.0.0.1. If you do that, limit access to your own network with Windows Firewall and never expose the port to the internet: the traffic is plain HTTP.
              </p>
            </div>
          </div>
        </div>
      )}

      {/* TAB 5: DEVICES & KEYS */}
      {activeTab === 'peers' && (
        <div className="space-y-8">
          <div className="rounded-[24px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-md p-8 shadow-sm space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-lg font-normal text-[var(--tx)] flex items-center gap-2 sora">
                <Users className="w-4 h-4 text-[var(--sig)]" />
                <span>Devices</span>
              </h2>
              <span
                className={`px-3 py-1 text-xs font-mono rounded-full font-semibold border ${
                  peers.filter((p) => p.sample_count > 0).length >= 2
                    ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                    : 'bg-amber-500/10 text-amber-400 border-amber-500/30'
                }`}
              >
                {peers.filter((p) => p.sample_count > 0).length >= 2
                  ? `${peers.filter((p) => p.sample_count > 0).length} devices reporting`
                  : 'Needs 2+ reporting devices'}
              </span>
            </div>
            <p className="text-xs text-[var(--mu)] leading-relaxed">
              Each device's samples are stored separately by device ID. With two or more reporting devices the Anomaly analytics page can also compare them, to tell a change on one machine from something every machine did.
              </p>
          </div>

          {isSession ? (
            <div className="rounded-[24px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-md p-8 shadow-sm space-y-2">
              <h2 className="text-lg font-normal text-[var(--tx)] flex items-center gap-2 sora">
                <Laptop className="w-4 h-4 text-[var(--vio)]" />
                <span>Add a device</span>
              </h2>
              <p className="text-xs text-[var(--mu)] leading-relaxed">
                You are signed in with an account, so make device keys on the <a href="#/auth" className="underline text-[var(--tx)]">Account page</a>. Each key sends data to your account only and can be revoked on its own. The username keys below are for the admin key setup.
              </p>
            </div>
          ) : (
          <div className="rounded-[24px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-md p-8 shadow-sm space-y-5">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-lg font-normal text-[var(--tx)] flex items-center gap-2 sora">
                  <Laptop className="w-4 h-4 text-[var(--vio)]" />
                  <span>Add a device with a username key</span>
                </h2>
                <p className="text-xs text-[var(--mu)] mt-1">
                  Makes a key that can only send data as one device ID.
                </p>
              </div>
              <span className="text-[11px] font-mono text-[var(--mu)]">Admin key only</span>
            </div>

            <form onSubmit={handleCreatePeer} className="grid grid-cols-1 md:grid-cols-4 gap-4 pt-2">
              <div>
                <label className="block text-[11px] font-medium text-[var(--mu)] mb-1">
                  Username
                </label>
                <input
                  type="text"
                  required
                  placeholder="e.g. alice"
                  value={newUsername}
                  onChange={(e) => setNewUsername(e.target.value)}
                  className="w-full text-xs font-mono px-4 py-2.5 rounded-full border border-[var(--ln)] bg-[var(--gl)] text-[var(--tx)] outline-none focus:border-[var(--tx)]"
                />
              </div>

              <div>
                <label className="block text-[11px] font-medium text-[var(--mu)] mb-1">
                  Device ID
                </label>
                <input
                  type="text"
                  required
                  placeholder="e.g. laptop-alice"
                  value={newDeviceId}
                  onChange={(e) => setNewDeviceId(e.target.value)}
                  className="w-full text-xs font-mono px-4 py-2.5 rounded-full border border-[var(--ln)] bg-[var(--gl)] text-[var(--tx)] outline-none focus:border-[var(--tx)]"
                />
              </div>

              <div>
                <label className="block text-[11px] font-medium text-[var(--mu)] mb-1">
                  Server LAN Host / IP
                </label>
                <input
                  type="text"
                  placeholder="127.0.0.1 or LAN IP"
                  value={bindHost}
                  onChange={(e) => setBindHost(e.target.value)}
                  className="w-full text-xs font-mono px-4 py-2.5 rounded-full border border-[var(--ln)] bg-[var(--gl)] text-[var(--tx)] outline-none focus:border-[var(--tx)]"
                />
              </div>

              <div className="flex items-end">
                <button
                  type="submit"
                  disabled={peerSubmitting}
                  className="w-full py-2.5 px-4 text-xs font-medium rounded-full bg-[var(--tx)] text-[var(--bg)] hover:opacity-90 shadow-sm transition-all disabled:opacity-50 cursor-pointer"
                >
                  {peerSubmitting ? 'Creating...' : 'Create key'}
                </button>
              </div>
            </form>
            {peerError && <p role="alert" className="text-xs text-rose-400 mt-3">{peerError}</p>}

            {createdPeerData && (
              <div className="p-5 rounded-2xl border border-emerald-500/40 bg-emerald-500/10 space-y-3 mt-4">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                    <span className="text-xs font-bold text-emerald-400">
                      Key created
                    </span>
                  </div>
                  <span className="text-[10px] uppercase font-mono px-2 py-0.5 rounded bg-rose-500/20 text-rose-400 font-bold">
                    Shown Once
                  </span>
                </div>

                <div className="flex items-center justify-between bg-[var(--gl)] text-emerald-400 font-mono text-xs p-3 rounded-2xl border border-[var(--ln)]">
                  <span className="truncate pr-4">{createdPeerData.key}</span>
                  <button
                    onClick={() => {
                      navigator.clipboard.writeText(createdPeerData.key);
                      setCopiedPeerKey(true);
                      setTimeout(() => setCopiedPeerKey(false), 2000);
                    }}
                    className="flex items-center gap-1 px-3 py-1 text-[11px] font-medium rounded-full bg-emerald-600 hover:bg-emerald-500 text-white transition-colors"
                  >
                    <Copy className="w-3 h-3" />
                    {copiedPeerKey ? 'Copied!' : 'Copy Key'}
                  </button>
                </div>

                <div className="space-y-1">
                  <span className="text-[11px] font-medium text-[var(--mu)]">
                    Command to run on that computer:
                  </span>
                  <div className="flex items-center justify-between bg-[var(--gl)] text-[var(--tx)] font-mono text-xs p-3 rounded-2xl border border-[var(--ln)]">
                    <span className="truncate pr-4">{createdPeerData.command}</span>
                    <button
                      onClick={() => {
                        navigator.clipboard.writeText(createdPeerData.command);
                        setCopiedPeerCmd(true);
                        setTimeout(() => setCopiedPeerCmd(false), 2000);
                      }}
                      className="flex items-center gap-1 px-3 py-1 text-[11px] font-medium rounded-full bg-[var(--tx)] text-[var(--bg)] transition-colors shrink-0"
                    >
                      <Copy className="w-3 h-3" />
                      {copiedPeerCmd ? 'Copied Command!' : 'Copy Command'}
                    </button>
                  </div>
                </div>
              </div>
            )}
          </div>
          )}

          {/* Registered Peers Directory */}
          {!isSession && (
          <div className="rounded-[24px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-md p-8 shadow-sm space-y-5">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-lg font-normal text-[var(--tx)] flex items-center gap-2 sora">
                  <Users className="w-4 h-4 text-[var(--sig)]" />
                  <span>Registered devices ({peers.length})</span>
                </h2>
                <p className="text-xs text-[var(--mu)] mt-1">
                  Devices that have a username key, and how much each has sent.
                </p>
              </div>
              <button
                type="button"
                onClick={fetchPeers}
                disabled={peersLoading}
                className="flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-full border border-[var(--ln)] bg-[var(--gl)] text-[var(--tx)] hover:border-[var(--tx)] transition-colors cursor-pointer"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${peersLoading ? 'animate-spin text-[var(--sig)]' : ''}`} />
                <span>Reload</span>
              </button>
            </div>

            <div className="overflow-x-auto rounded-2xl border border-[var(--ln)]">
              <table className="w-full text-left text-xs">
                <thead className="bg-[var(--gl)]/60 border-b border-[var(--ln)] text-[var(--mu)] font-semibold font-mono">
                  <tr>
                    <th className="px-4 py-3">Username</th>
                    <th className="px-4 py-3">Device ID</th>
                    <th className="px-4 py-3">Created At</th>
                    <th className="px-4 py-3">Last Seen</th>
                    <th className="px-4 py-3">Sample Count</th>
                    <th className="px-4 py-3">State</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--ln)] font-mono text-xs">
                  {peers.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-4 py-8 text-center text-[var(--mu)] font-sans">
                        {peersLoading ? 'Loading registered devices...' : 'No devices have a username key yet. Use the form above to add one.'}
                      </td>
                    </tr>
                  ) : (
                    peers.map((p) => (
                      <tr key={p.device_id} className="hover:bg-[var(--gl)]/30 transition-colors">
                        <td className="px-4 py-3 text-[var(--tx)] font-sans font-medium">@{p.username}</td>
                        <td className="px-4 py-3 text-[var(--sig)] font-semibold">{p.device_id}</td>
                        <td className="px-4 py-3 text-[var(--mu)] text-[11px]">{p.created_at || '—'}</td>
                        <td className="px-4 py-3 text-[var(--mu)] text-[11px]">{p.last_seen || '—'}</td>
                        <td className="px-4 py-3 text-[var(--tx)] font-sans">{p.sample_count} samples</td>
                        <td className="px-4 py-3 font-sans">
                          <span
                            className={`px-2.5 py-0.5 text-[10px] font-semibold uppercase rounded-full ${
                              p.state === 'active'
                                ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20'
                                : 'bg-amber-500/10 text-amber-400 border border-amber-500/20'
                            }`}
                          >
                            {p.state}
                          </span>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
          )}
        </div>
      )}

      {/* TAB 6: THEMES & AESTHETICS */}
      {activeTab === 'appearance' && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-8 items-stretch">
          <div className="rounded-[24px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-md p-8 shadow-sm space-y-5">
            <div>
              <h2 className="text-lg font-normal text-[var(--tx)] flex items-center gap-2 sora">
                <Sparkles className="w-4 h-4 text-[var(--sig)]" />
                <span>Theme appearance & palette</span>
              </h2>
              <p className="text-xs text-[var(--mu)] mt-1">
                Light or dark. The choice is remembered in this browser.
              </p>
            </div>

            <div className="grid grid-cols-2 gap-4 pt-2">
              <button
                type="button"
                onClick={() => {
                  if (theme !== 'light') toggleTheme();
                }}
                className={`p-5 rounded-2xl border text-left transition-all cursor-pointer ${
                  theme === 'light'
                    ? 'border-[var(--tx)] ring-2 ring-[var(--tx)]/10 bg-[var(--gl)] shadow-md'
                    : 'border-[var(--ln)] bg-[var(--gl)]/30 hover:border-[var(--tx)]'
                }`}
              >
                <div className="flex items-center justify-between mb-3">
                  <Sun className="w-5 h-5 text-amber-400" />
                  {theme === 'light' && <CheckCircle2 className="w-4 h-4 text-[var(--sig)]" />}
                </div>
                <div className="font-semibold text-xs text-[var(--tx)]">Light</div>
                <div className="text-[10px] text-[var(--mu)] mt-1">White cards with thin borders</div>
              </button>

              <button
                type="button"
                onClick={() => {
                  if (theme !== 'dark') toggleTheme();
                }}
                className={`p-5 rounded-2xl border text-left transition-all cursor-pointer ${
                  theme === 'dark'
                    ? 'border-[var(--tx)] ring-2 ring-[var(--tx)]/10 bg-[var(--gl)] shadow-md'
                    : 'border-[var(--ln)] bg-[var(--gl)]/30 hover:border-[var(--tx)]'
                }`}
              >
                <div className="flex items-center justify-between mb-3">
                  <Moon className="w-5 h-5 text-indigo-400" />
                  {theme === 'dark' && <CheckCircle2 className="w-4 h-4 text-[var(--sig)]" />}
                </div>
                <div className="font-semibold text-xs text-[var(--tx)]">Dark</div>
                <div className="text-[10px] text-[var(--mu)] mt-1">Dark blue with bright status colours</div>
              </button>
            </div>
          </div>

          <div className="rounded-[24px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-md p-8 shadow-sm space-y-5">
            <div>
              <h2 className="text-lg font-normal text-[var(--tx)] flex items-center gap-2 sora">
                <Layers className="w-4 h-4 text-[var(--vio)]" />
                <span>Background</span>
              </h2>
              <p className="text-xs text-[var(--mu)] mt-1">
                The animated backdrop.
              </p>
            </div>

            <div className="p-5 rounded-2xl border border-[var(--ln)] bg-[var(--gl)]/40 space-y-2">
              <span className="text-xs font-semibold text-[var(--tx)] block">
                Animated backdrop
              </span>
              <p className="text-[11px] text-[var(--mu)] leading-relaxed">
                A slow 3D backdrop that reacts to whether data is arriving. If WebGL is unavailable or reduced motion is on, a still backdrop is used instead.
              </p>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
