import React, { useState, useEffect } from 'react';
import { useAuth } from '../../hooks/useAuth';
import { api, SESSION_KEY } from '../../services/api';
import { AccountPanel } from '../common/AccountPanel';
import { AdminPanel } from '../common/AdminPanel';
import {
  Shield,
  KeyRound,
  Copy,
  Check,
  Eye,
  EyeOff,
  LogOut,
  PlusCircle,
  Laptop,
  CheckCircle2,
  AlertTriangle,
  Terminal,
} from 'lucide-react';

export const AuthView: React.FC = () => {
  const { apiKey, setApiKey, clearApiKey, isAuthenticated } = useAuth();
  const isSession = apiKey === SESSION_KEY;   // signed in with an account; otherwise the server's admin key, or nothing
  const [inputKey, setInputKey] = useState(apiKey || '');
  const [showKey, setShowKey] = useState(false);
  const [copiedKey, setCopiedKey] = useState(false);
  const [testingAuth, setTestingAuth] = useState(false);
  const [authFeedback, setAuthFeedback] = useState<{ status: 'idle' | 'success' | 'error'; message: string }>({
    status: 'idle',
    message: '',
  });

  // Peer Node Generation State
  const [peerUsername, setPeerUsername] = useState('');
  const [peerDeviceId, setPeerDeviceId] = useState('');
  const [peerError, setPeerError] = useState('');
  const [generatingPeer, setGeneratingPeer] = useState(false);
  const [generatedPeerResult, setGeneratedPeerResult] = useState<{
    device_key: string;
    device_id: string;
    username: string;
  } | null>(null);
  const [copiedPeerCmd, setCopiedPeerCmd] = useState(false);

  // Peer Roster State
  const [peersList, setPeersList] = useState<
    Array<{
      username: string;
      device_id: string;
      created_at: string;
      last_seen: string;
      sample_count: number;
      state: string;
    }>
  >([]);
  const [loadingPeers, setLoadingPeers] = useState(false);

  const loadPeers = async () => {
    if (!apiKey) return;
    setLoadingPeers(true);
    try {
      const res = await api.getPeers(apiKey);
      setPeersList(res.peers || []);
    } catch {
      // Peer registry endpoint might require admin key
    } finally {
      setLoadingPeers(false);
    }
  };

  useEffect(() => {
    if (apiKey) {
      loadPeers();
    }
  }, [apiKey]);

  const handleSaveAndTestKey = async () => {
    const trimmed = inputKey.trim();
    if (!trimmed) {
      setAuthFeedback({ status: 'error', message: 'Paste the admin key first.' });
      return;
    }

    setTestingAuth(true);
    setAuthFeedback({ status: 'idle', message: 'Checking the key...' });

    try {
      const devList = await api.getDevices(trimmed);
      setApiKey(trimmed);
      setAuthFeedback({
        status: 'success',
        message: `Key accepted. This server has ${devList.length} device(s).`,
      });
      loadPeers();
    } catch (err: any) {
      setAuthFeedback({
        status: 'error',
        message: err.message || 'The key was not accepted, or the server cannot be reached.',
      });
    } finally {
      setTestingAuth(false);
    }
  };

  const handleCopyKey = () => {
    if (!apiKey) return;
    navigator.clipboard.writeText(apiKey);
    setCopiedKey(true);
    setTimeout(() => setCopiedKey(false), 2000);
  };

  const handleGeneratePeerKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!peerUsername.trim() || !peerDeviceId.trim() || !apiKey) return;
    const ok = /^[A-Za-z0-9_.-]{1,64}$/;
    if (!ok.test(peerUsername.trim()) || !ok.test(peerDeviceId.trim())) {
      setPeerError('The owner name and laptop name may only contain letters, numbers, dot, dash and underscore (64 at most).');
      return;
    }
    setPeerError('');
    setGeneratingPeer(true);
    try {
      const res = await api.createPeer(apiKey, {
        username: peerUsername.trim(),
        device_id: peerDeviceId.trim(),
      });
      setGeneratedPeerResult({
        device_key: res.device_key,
        device_id: res.device_id,
        username: res.username,
      });
      setPeerUsername('');
      setPeerDeviceId('');
      loadPeers();
    } catch (err: any) {
      setPeerError(`Could not create the key: ${err.message || 'unknown error'}`);
    } finally {
      setGeneratingPeer(false);
    }
  };

  const copyPeerCliCommand = () => {
    if (!generatedPeerResult) return;
    const serverUrl = window.location.origin;
    const cmd = `python -u -m telemetry.agent --server ${serverUrl} --key-file device_key.txt --device-id ${generatedPeerResult.device_id} --interval 15 --flush-every 4`;
    navigator.clipboard.writeText(cmd);
    setCopiedPeerCmd(true);
    setTimeout(() => setCopiedPeerCmd(false), 2500);
  };

  const keyPreview = apiKey
    ? apiKey.length > 8
      ? `${apiKey.slice(0, 4)}••••••••${apiKey.slice(-4)}`
      : '••••••••'
    : 'None';

  return (
    <div className="w-full max-w-6xl mx-auto px-6 py-12 md:py-16 space-y-16">
      {/* 1. Futuristic Header */}
      <section className="space-y-4 pb-8 border-b border-[var(--ln)]">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-2xl border border-[var(--ln)] bg-[var(--gl)] flex items-center justify-center">
            <Shield className="w-5 h-5 text-[var(--sig)]" />
          </div>
          <div>
            <span className="text-xs uppercase tracking-widest text-[var(--mu)] font-mono">
              Sign-in &amp; device keys
            </span>
            <h1 className="font-light text-[clamp(32px,5vw,56px)] leading-[1.05] tracking-[-0.035em] text-[var(--tx)] sora">
              {isSession ? 'Your account' : 'Account & keys'}
            </h1>
          </div>
        </div>
        <p className="text-[var(--mu)] text-lg max-w-2xl leading-relaxed">
          {isSession
            ? 'Your sign-in, the keys that let your laptops send data to your account, and your data controls.'
            : 'Sign in with an account, or use the server admin key to invite people, check the server and create keys for laptops.'}
        </p>
      </section>

      {/* 2. Authentication Status Hero Banner */}
      <section className="p-6 md:p-8 rounded-[28px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-2xl shadow-xl flex flex-col md:flex-row items-start md:items-center justify-between gap-6">
        <div className="flex items-center gap-5">
          <div
            className={`w-14 h-14 rounded-2xl flex items-center justify-center border transition-all ${
              isAuthenticated
                ? 'border-[var(--sig)]/40 bg-[var(--sig)]/10 text-[var(--sig)] shadow-[0_0_24px_rgba(110,231,208,0.2)]'
                : 'border-[var(--amb)]/40 bg-[var(--amb)]/10 text-[var(--amb)] shadow-[0_0_24px_rgba(255,180,84,0.2)]'
            }`}
          >
            <KeyRound className="w-7 h-7" />
          </div>
          <div className="space-y-1">
            <div className="flex items-center gap-2.5">
              <span className="text-xl font-normal text-[var(--tx)] sora">
                {!isAuthenticated ? 'Not signed in' : isSession ? 'Signed in' : 'Admin key active'}
              </span>
              <span
                className={`px-2.5 py-0.5 rounded-full text-xs font-mono font-medium border ${
                  isAuthenticated
                    ? 'border-[var(--sig)]/40 bg-[var(--sig)]/15 text-[var(--sig)]'
                    : 'border-[var(--amb)]/40 bg-[var(--amb)]/15 text-[var(--amb)]'
                }`}
              >
                {!isAuthenticated ? 'LOCKED' : isSession ? 'SIGNED IN' : 'ADMIN'}
              </span>
            </div>
            <p className="text-xs text-[var(--mu)] font-mono">
              {isSession
                ? 'Your sign-in lives in a private cookie that the page cannot read.'
                : <>Key: <span className="text-[var(--tx)]">{keyPreview}</span> | sent as <code className="text-[var(--sig)] font-mono">X-API-Key</code></>}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-3 w-full md:w-auto">
          {isAuthenticated && !isSession && (
            <button
              onClick={handleCopyKey}
              className="btn-pill text-xs flex items-center gap-2"
              title="Copy the admin key"
            >
              {copiedKey ? <Check className="w-3.5 h-3.5 text-[var(--sig)]" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copiedKey ? 'Copied' : 'Copy key'}</span>
            </button>
          )}

          {isAuthenticated ? (isSession ? null : (   // an account signs out from the Account box below
            <button
              onClick={() => {
                clearApiKey();
                setInputKey('');
                setAuthFeedback({ status: 'idle', message: 'The admin key was forgotten.' });
              }}
              className="btn-pill text-xs flex items-center gap-2 text-[var(--rest)] border-[var(--rest)]/40 hover:bg-[var(--rest)]/10"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span>Forget the admin key</span>
            </button>
          )) : (
            <span className="text-xs text-[var(--mu)]">Sign in, or paste the admin key below</span>
          )}
        </div>
      </section>

      {apiKey === SESSION_KEY && <AccountPanel />}
      {isAuthenticated && apiKey !== SESSION_KEY && <AdminPanel />}

      {/* 3. Admin key and laptop keys (not for a signed-in account: it has its own device keys above) */}
      {!isSession && (<>
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-8">
        {/* Left Card: Master Admin Key */}
        <div className="p-8 rounded-[28px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-xl space-y-6 flex flex-col justify-between">
          <div className="space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-xl font-normal text-[var(--tx)] sora flex items-center gap-2.5">
                <Shield className="w-4 h-4 text-[var(--sig)]" />
                <span>Server admin key</span>
              </h2>
              <span className="text-xs font-mono text-[var(--mu)]">Full access</span>
            </div>
            <p className="text-xs text-[var(--mu)] leading-relaxed">
              The key created when this server first started (server_data/api_key.txt). It can read and change everything, so use it only on the computer that runs the server. People should sign in with an account instead.
            </p>

            <div className="space-y-2">
              <label className="text-xs font-medium text-[var(--tx)] block">Admin key</label>
              <div className="relative">
                <input
                  type={showKey ? 'text' : 'password'}
                  value={inputKey}
                  onChange={(e) => setInputKey(e.target.value)}
                  placeholder="Paste the admin key..."
                  className="w-full px-4 py-3 rounded-2xl border border-[var(--ln)] bg-[var(--bg)]/80 text-[var(--tx)] font-mono text-sm placeholder:text-[var(--mu)] focus:outline-none focus:border-[var(--sig)] transition-colors pr-12"
                />
                <button
                  type="button"
                  onClick={() => setShowKey(!showKey)}
                  className="absolute right-3.5 top-1/2 -translate-y-1/2 text-[var(--mu)] hover:text-[var(--tx)] transition-colors"
                >
                  {showKey ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            {authFeedback.status !== 'idle' && (
              <div
                className={`p-3.5 rounded-2xl border text-xs flex items-center gap-2.5 ${
                  authFeedback.status === 'success'
                    ? 'border-[var(--sig)]/40 bg-[var(--sig)]/10 text-[var(--sig)]'
                    : 'border-[var(--rest)]/40 bg-[var(--rest)]/10 text-[var(--rest)]'
                }`}
              >
                {authFeedback.status === 'success' ? (
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                ) : (
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                )}
                <span>{authFeedback.message}</span>
              </div>
            )}
          </div>

          <div className="pt-4 border-t border-[var(--ln)] flex justify-end">
            <button
              onClick={handleSaveAndTestKey}
              disabled={testingAuth}
              className="btn-pill btn-main text-sm w-full sm:w-auto"
            >
              {testingAuth ? 'Checking...' : 'Use this key'}
            </button>
          </div>
        </div>

        {/* Right Card: Scoped Peer Node Token Generator */}
        <div className="p-8 rounded-[28px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-xl space-y-6 flex flex-col justify-between">
          <div className="space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-xl font-normal text-[var(--tx)] sora flex items-center gap-2.5">
                <Laptop className="w-4 h-4 text-[var(--vio)]" />
                <span>Key for another laptop</span>
              </h2>
              <span className="text-xs font-mono text-[var(--vio)]">Send-only key</span>
            </div>
            <p className="text-xs text-[var(--mu)] leading-relaxed">
              Create a key for one laptop. It can only send that laptop's data and cannot read anything. Give each laptop its own key, and revoke it by replacing it.
            </p>

            <form onSubmit={handleGeneratePeerKey} className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-[var(--tx)] block">Owner name</label>
                  <input
                    type="text"
                    value={peerUsername}
                    onChange={(e) => setPeerUsername(e.target.value)}
                    placeholder="e.g. work-laptop"
                    className="w-full px-4 py-2.5 rounded-2xl border border-[var(--ln)] bg-[var(--bg)]/80 text-[var(--tx)] text-xs placeholder:text-[var(--mu)] focus:outline-none focus:border-[var(--vio)]"
                    required
                  />
                </div>
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-[var(--tx)] block">Laptop name (device ID)</label>
                  <input
                    type="text"
                    value={peerDeviceId}
                    onChange={(e) => setPeerDeviceId(e.target.value)}
                    placeholder="e.g. laptop-macbook"
                    className="w-full px-4 py-2.5 rounded-2xl border border-[var(--ln)] bg-[var(--bg)]/80 text-[var(--tx)] text-xs placeholder:text-[var(--mu)] focus:outline-none focus:border-[var(--vio)]"
                    required
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={generatingPeer || !isAuthenticated}
                className="btn-pill text-xs flex items-center justify-center gap-2 w-full border-[var(--vio)]/50 text-[var(--vio)] hover:bg-[var(--vio)]/10"
              >
                <PlusCircle className="w-3.5 h-3.5" />
                <span>{generatingPeer ? 'Creating...' : 'Create laptop key'}</span>
              </button>
            </form>
            {peerError && <p role="alert" className="text-xs text-rose-400 mt-3">{peerError}</p>}

            {generatedPeerResult && (
              <div className="p-4 rounded-2xl border border-[var(--sig)]/40 bg-[var(--sig)]/5 space-y-3">
                <div className="flex items-center justify-between text-xs text-[var(--sig)] font-medium">
                  <span>Key created. It is shown once.</span>
                  <span className="font-mono">{generatedPeerResult.device_id}</span>
                </div>
                <div className="p-2.5 rounded-xl bg-[var(--bg)] border border-[var(--ln)] font-mono text-[11px] text-[var(--tx)] select-all truncate">
                  {generatedPeerResult.device_key}
                </div>
                <button
                  type="button"
                  onClick={copyPeerCliCommand}
                  className="btn-pill text-xs w-full flex items-center justify-center gap-2 bg-[var(--sig)]/15 border-[var(--sig)]/30 text-[var(--sig)]"
                >
                  <Terminal className="w-3.5 h-3.5" />
                  <span>{copiedPeerCmd ? 'Copied' : 'Copy the agent start command'}</span>
                </button>
              </div>
            )}
          </div>

          <div className="pt-4 border-t border-[var(--ln)] text-xs text-[var(--mu)]">
            On that laptop, save the key in <code>device_key.txt</code>, then run the copied command from the project folder. Comparing laptops with each other needs at least two reporting.
          </div>
        </div>
      </section>

      {/* 4. Laptops that have a key */}
      <section className="space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-xl font-normal text-[var(--tx)] sora">
            Laptops with a key ({peersList.length})
          </h2>
          <button
            onClick={loadPeers}
            disabled={loadingPeers || !apiKey}
            className="btn-pill text-xs"
          >
            {loadingPeers ? 'Refreshing...' : 'Refresh'}
          </button>
        </div>

        <div className="rounded-[24px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-md overflow-hidden">
          {peersList.length > 0 ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs border-collapse">
                <thead>
                  <tr className="border-b border-[var(--ln)] text-[var(--mu)] font-medium uppercase tracking-wider">
                    <th className="p-4 pl-6">Device ID</th>
                    <th className="p-4">Owner</th>
                    <th className="p-4">Created</th>
                    <th className="p-4">Last Activity</th>
                    <th className="p-4">Samples</th>
                    <th className="p-4 pr-6">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--ln)]">
                  {peersList.map((p) => (
                    <tr key={p.device_id} className="hover:bg-[var(--ln)]/30 transition-colors">
                      <td className="p-4 pl-6 font-mono font-medium text-[var(--tx)]">{p.device_id}</td>
                      <td className="p-4 text-[var(--mu)]">{p.username}</td>
                      <td className="p-4 text-[var(--mu)] font-mono">
                        {new Date(p.created_at).toLocaleDateString()}
                      </td>
                      <td className="p-4 text-[var(--mu)] font-mono">
                        {new Date(p.last_seen).toLocaleTimeString()}
                      </td>
                      <td className="p-4 font-mono tabular-nums text-[var(--tx)]">{p.sample_count}</td>
                      <td className="p-4 pr-6">
                        <span
                          className={`px-2 py-0.5 rounded-full font-mono text-[10px] uppercase ${
                            p.state === 'active'
                              ? 'bg-[var(--sig)]/15 text-[var(--sig)] border border-[var(--sig)]/30'
                              : 'bg-[var(--amb)]/15 text-[var(--amb)] border border-[var(--amb)]/30'
                          }`}
                        >
                          {p.state}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="p-8 text-center text-xs text-[var(--mu)] space-y-1">
              <p>No other laptop has a key yet.</p>
              <p className="text-[11px]">Create a laptop key above to add another laptop.</p>
            </div>
          )}
        </div>
      </section>
      </>)}
    </div>
  );
};
