import React, { useEffect, useState } from 'react';
import { KeyRound, ShieldAlert, X } from 'lucide-react';
import { useAuth } from '../../hooks/useAuth';
import { SESSION_KEY, accountApi } from '../../services/api';
import { Button } from './Button';

type Mode = 'signin' | 'signup' | 'recover' | 'forgot' | 'reset' | 'key';

const input =
  'w-full px-4 py-2.5 text-sm bg-[var(--gl)] border border-[var(--ln)] rounded-full text-[var(--tx)] placeholder:text-[var(--mu)]/60 focus:outline-none focus:border-[var(--vio)] transition-all';

export const ApiKeyModal: React.FC = () => {
  const { apiKey, setApiKey, isAuthModalOpen, closeAuthModal } = useAuth();
  const resetToken = new URLSearchParams(window.location.hash.split('?')[1] || '').get('token') || '';
  const [mode, setMode] = useState<Mode>(window.location.hash.startsWith('#/reset') && resetToken ? 'reset' : 'signin');
  const [emailReset, setEmailReset] = useState(false);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [invite, setInvite] = useState('');
  const [inviteRequired, setInviteRequired] = useState(false);
  const [name, setName] = useState('');
  const [phone, setPhone] = useState('');
  const [code, setCode] = useState('');
  const [adminKey, setAdminKey] = useState('');
  const [accepted, setAccepted] = useState(false);
  const [notice, setNotice] = useState('');
  const [codes, setCodes] = useState<string[] | null>(null);
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState('');

  useEffect(() => {
    accountApi.config().then((c) => { setEmailReset(c.email_reset); setInviteRequired(c.invite_required); }).catch(() => undefined);
  }, []);

  useEffect(() => {
    if (mode === 'signup' && !notice) accountApi.notice().then((n) => setNotice(n.text)).catch(() => undefined);
  }, [mode, notice]);

  if (!isAuthModalOpen) return null;

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setMsg('');
    try {
      await fn();
    } catch (e) {
      setMsg(e instanceof Error ? e.message : 'Something went wrong');
    } finally {
      setBusy(false);
    }
  };

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    void run(async () => {
      if (mode === 'key') {
        if (!adminKey.trim()) throw new Error('API key cannot be empty');
        setApiKey(adminKey.trim());
      } else if (mode === 'signin') {
        await accountApi.login(email, password);
        setPassword('');
        setApiKey(SESSION_KEY);
      } else if (mode === 'signup') {
        const r = await accountApi.signup({ email, password, invite: invite.trim(), name: name.trim(), phone: phone.trim(), accept_notice: accepted });
        setPassword('');
        setCodes(r.recovery_codes);
      } else if (mode === 'forgot') {
        await accountApi.forgot(email);
        setMsg('If that email has an account, a reset link is on its way. It works for 30 minutes.');
      } else if (mode === 'reset') {
        await accountApi.reset(resetToken, password);
        setPassword('');
        window.location.hash = '#/command';
        setMode('signin');
        setMsg('Password changed. Sign in with the new one.');
      } else {
        const r = await accountApi.recover(email, code.trim(), password);
        setPassword('');
        setCode('');
        setMode('signin');
        setMsg(`Password changed. ${r.recovery_codes_left} recovery codes left. Sign in now.`);
      }
    });
  };

  const tab = (m: Mode, label: string) => (
    <button
      type="button"
      onClick={() => { setMode(m); setMsg(''); }}
      className={`px-3 py-1 text-xs rounded-full border cursor-pointer ${mode === m ? 'border-[var(--tx)] text-[var(--tx)]' : 'border-[var(--ln)] text-[var(--mu)]'}`}
    >
      {label}
    </button>
  );

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="api-key-modal-title"
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-sm animate-in fade-in duration-200"
    >
      <div className="relative w-full max-w-md max-h-[92vh] overflow-y-auto p-6 bg-[var(--gl)] backdrop-blur-2xl border border-[var(--ln)] rounded-[20px] shadow-2xl text-[var(--tx)]">
        {apiKey && !codes && (
          <button
            type="button"
            onClick={closeAuthModal}
            aria-label="Close modal"
            className="absolute top-4 right-4 w-8 h-8 rounded-full flex items-center justify-center text-[var(--mu)] hover:text-[var(--tx)] border border-[var(--ln)] bg-[var(--gl)] transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        )}

        <div className="flex items-center gap-3.5 mb-5">
          <div className="w-10 h-10 rounded-full flex items-center justify-center bg-[var(--gl)] border border-[var(--ln)] text-[var(--sig)]">
            <KeyRound className="w-5 h-5" />
          </div>
          <div>
            <h2 id="api-key-modal-title" className="text-lg font-normal text-[var(--tx)] sora">
              {codes ? 'Save your recovery codes' : 'Sign in to Habitus'}
            </h2>
            <p className="text-xs text-[var(--mu)]">Your data is kept apart from every other user&apos;s</p>
          </div>
        </div>

        {codes ? (
          <div className="space-y-4">
            <p className="text-xs text-[var(--mu)] leading-relaxed">
              If you forget your password, each of these codes can reset it once. They are shown only now and are not stored in readable form. Keep them somewhere safe, away from this computer.
            </p>
            <pre className="p-3 rounded-2xl border border-[var(--ln)] font-mono text-sm leading-7 select-all">{codes.join('\n')}</pre>
            <label className="flex items-center gap-2 text-xs text-[var(--mu)] cursor-pointer">
              <input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} /> I have saved these codes
            </label>
            <div className="flex justify-end">
              <Button variant="main" size="sm" disabled={!saved} onClick={() => { setCodes(null); setApiKey(SESSION_KEY); }}>
                Continue
              </Button>
            </div>
          </div>
        ) : (
          <form onSubmit={submit} className="space-y-4">
            <div className="flex flex-wrap gap-2">
              {tab('signin', 'Sign in')}
              {tab('signup', 'Create account')}
              {tab('recover', 'Recovery code')}
              {emailReset && tab('forgot', 'Email me a link')}
              {tab('key', 'Admin key')}
            </div>

            {mode === 'key' ? (
              <input
                type="password"
                value={adminKey}
                onChange={(e) => setAdminKey(e.target.value)}
                placeholder="Paste the server admin key"
                aria-label="Server API key"
                className={`${input} font-mono`}
                autoFocus
              />
            ) : (
              <>
                {mode !== 'reset' && <input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} placeholder="Email" aria-label="Email" autoComplete="email" className={input} autoFocus />}
                {mode === 'signup' && (
                  <>
                    <input type="text" required value={name} onChange={(e) => setName(e.target.value)} placeholder="Your name" aria-label="Name" autoComplete="name" maxLength={100} className={input} />
                    <input type="tel" value={phone} onChange={(e) => setPhone(e.target.value)} placeholder="Phone number (optional)" aria-label="Phone number" autoComplete="tel" maxLength={30} className={input} />
                    <input type="text" required={inviteRequired} value={invite} onChange={(e) => setInvite(e.target.value)} placeholder={inviteRequired ? 'Invite code (ask the administrator)' : 'Invite code (optional)'} aria-label="Invite code" className={`${input} font-mono`} />
                  </>
                )}
                {mode === 'reset' && <p className="text-xs text-[var(--mu)]">Choose a new password for your account.</p>}
                {mode === 'recover' && (
                  <input type="text" required value={code} onChange={(e) => setCode(e.target.value)} placeholder="One recovery code (xxxxx-xxxxx)" aria-label="Recovery code" className={`${input} font-mono`} />
                )}
                {mode !== 'forgot' && <input
                  type="password"
                  required
                  minLength={mode === 'signin' ? 1 : 10}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={mode === 'signin' ? 'Password' : 'New password (10+ characters)'}
                  aria-label="Password"
                  autoComplete={mode === 'signin' ? 'current-password' : 'new-password'}
                  className={input}
                />}
                {mode === 'signup' && (
                  <div className="space-y-2">
                    <p className="p-3 max-h-32 overflow-y-auto rounded-2xl border border-[var(--ln)] text-[11px] leading-relaxed text-[var(--mu)]">{notice}</p>
                    <label className="flex items-center gap-2 text-xs text-[var(--mu)] cursor-pointer">
                      <input type="checkbox" checked={accepted} onChange={(e) => setAccepted(e.target.checked)} /> I have read the privacy notice
                    </label>
                  </div>
                )}
              </>
            )}

            {msg && <p className="text-xs text-[var(--rest)]" role="status">{msg}</p>}

            <div className="p-3.5 bg-[var(--gl)] border border-[var(--ln)] rounded-2xl flex items-start gap-3 text-xs text-[var(--mu)]">
              <ShieldAlert className="w-4 h-4 text-[var(--sig)] shrink-0 mt-0.5" />
              <p className="leading-relaxed">
                {mode === 'key'
                  ? 'The administrator key opens the original single-user data. It stays in this tab only and is sent as a request header.'
                  : `Signing in sets a private cookie the page cannot read.${inviteRequired ? ' Accounts are by invitation only.' : ''}`}
              </p>
            </div>

            <div className="flex items-center justify-end gap-3 pt-3 border-t border-[var(--ln)]">
              <Button type="submit" variant="main" size="sm" disabled={busy || (mode === 'signup' && !accepted)}>
                {mode === 'signin' ? 'Sign in' : mode === 'signup' ? 'Create account' : mode === 'recover' || mode === 'reset' ? 'Reset password' : mode === 'forgot' ? 'Send link' : 'Authorize session'}
              </Button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
};
