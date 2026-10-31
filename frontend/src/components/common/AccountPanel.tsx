import React, { useCallback, useEffect, useState } from 'react';
import { accountApi, type DeviceKeyInfo } from '../../services/api';
import { useAuth } from '../../hooks/useAuth';
import { Button } from './Button';

const box = 'p-6 rounded-[28px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-xl space-y-4';
const field =
  'px-4 py-2 text-sm bg-[var(--gl)] border border-[var(--ln)] rounded-full text-[var(--tx)] focus:outline-none focus:border-[var(--vio)]';

/** Account: this user's device keys, recovery codes, data export and deletion. Shown for cookie sessions only. */
export const AccountPanel: React.FC = () => {
  const { clearApiKey } = useAuth();
  const [email, setEmail] = useState('');
  const [who, setWho] = useState('');
  const [keys, setKeys] = useState<DeviceKeyInfo[]>([]);
  const [label, setLabel] = useState('my laptop');
  const [fresh, setFresh] = useState('');
  const [linking, setLinking] = useState<'' | 'preparing' | 'done'>('');
  const [password, setPassword] = useState('');
  const [codes, setCodes] = useState<string[]>([]);
  const [msg, setMsg] = useState('');
  const [newPw, setNewPw] = useState('');

  const load = useCallback(() => {
    accountApi.me().then((m) => { setEmail(m.email); setWho([m.name, m.phone].filter(Boolean).join(' · ')); }).catch(() => undefined);
    accountApi.deviceKeys().then(setKeys).catch(() => undefined);
  }, []);
  useEffect(load, [load]);

  const guard = async (fn: () => Promise<void>) => {
    setMsg('');
    try {
      await fn();
    } catch (e) {
      setMsg(e instanceof Error ? e.message : 'Something went wrong');
      setLinking('');
    }
  };

  return (
    <section className={box} aria-label="Account">
      <div className="flex items-center justify-between">
        <h2 className="text-xl font-normal text-[var(--tx)] sora">Your account</h2>
        <span className="text-xs font-mono text-[var(--mu)]">{who ? `${who} · ` : ''}{email}</span>
      </div>

      <div className="space-y-2">
        <h3 className="text-sm text-[var(--tx)]">Connect a laptop</h3>
        <p className="text-xs text-[var(--mu)] leading-relaxed">
          On the Windows laptop you want to watch, click the button and open the file it downloads. That is all: the laptop links itself,
          runs in the background and keeps reporting after restarts. If Windows says it protected your PC, click <em>More info</em> then <em>Run anyway</em>.
        </p>
        <Button
          onClick={() => guard(async () => {
            // The key travels in the file name, so the downloaded app links itself without the user copying anything.
            // Saved from a blob: a link to the file itself would take the server's Content-Disposition name and lose the key.
            setLinking('preparing');
            const res = await fetch('/HabitusConnect.exe', { cache: 'no-store' });
            if (!res.ok) throw new Error(`The download is not available right now (HTTP ${res.status}). Try again in a minute.`);
            const file = await res.blob();
            const key = (await accountApi.createDeviceKey(label)).key;
            const url = URL.createObjectURL(file);
            const a = document.createElement('a');
            a.href = url;
            a.download = `HabitusConnect-${key}.exe`;
            document.body.appendChild(a);
            a.click();
            a.remove();
            setTimeout(() => URL.revokeObjectURL(url), 60_000);
            setLinking('done');
            load();
          })}
        >
          Connect this laptop
        </Button>
        {linking === 'preparing' && <p className="text-xs text-[var(--mu)]">Preparing the download (16 MB)…</p>}
        {linking === 'done' && (
          <p className="text-xs text-[var(--sig)]">Downloaded. Open the file; this laptop appears on the dashboard about a minute later. Nothing to paste.</p>
        )}
        {!/Windows/i.test(navigator.userAgent) && (
          <p className="text-xs text-[var(--mu)]">The download is for Windows 10 and 11. Mac and Linux are not supported yet.</p>
        )}
        <details className="text-xs text-[var(--mu)]">
          <summary className="cursor-pointer">Other ways: a key for running the agent yourself</summary>
          <p className="mt-2 leading-relaxed">
            A device key lets one computer send data to your account and nothing else (it cannot read anything). It is shown once.
          </p>
          <div className="flex flex-wrap gap-2 mt-2">
            <input className={field} value={label} onChange={(e) => setLabel(e.target.value)} aria-label="Device label" maxLength={60} />
            <Button size="sm" onClick={() => guard(async () => { setFresh((await accountApi.createDeviceKey(label)).key); load(); })}>
              Create device key
            </Button>
          </div>
          {fresh && <p className="mt-2">Pass it to the agent with <code>--key-file</code>, or paste it when HabitusConnect.exe asks.</p>}
          {fresh && <pre className="mt-2 p-3 rounded-2xl border border-[var(--ln)] font-mono text-xs break-all whitespace-pre-wrap select-all">{fresh}</pre>}
        </details>
        <ul className="text-xs text-[var(--mu)] space-y-1">
          {keys.filter((k) => !k.revoked).map((k) => (
            <li key={k.key_id} className="flex items-center justify-between gap-3">
              <span>{k.label} · created {k.created.slice(0, 10)} · {k.last_used ? `last used ${k.last_used.slice(0, 16).replace('T', ' ')}` : 'never used'}</span>
              <Button size="sm" onClick={() => guard(async () => { await accountApi.revokeDeviceKey(k.key_id); load(); })}>Revoke</Button>
            </li>
          ))}
        </ul>
      </div>

      <div className="space-y-2 pt-3 border-t border-[var(--ln)]">
        <h3 className="text-sm text-[var(--tx)]">Password-sensitive actions</h3>
        <input className={field} type="password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder="Current password" aria-label="Current password" autoComplete="current-password" />
        <div className="flex flex-wrap gap-2">
          <Button size="sm" onClick={() => guard(async () => setCodes((await accountApi.newRecoveryCodes(password)).recovery_codes))}>New recovery codes</Button>
          <a className="inline-flex items-center px-3.5 py-1.5 text-xs rounded-full border border-[var(--ln)] text-[var(--tx)]" href="/api/auth/export" download>Download my data</a>
          <Button
            size="sm"
            onClick={() => {
              if (!window.confirm('Delete your account and ALL of your stored data? This cannot be undone.')) return;
              void guard(async () => { await accountApi.deleteAccount(password); clearApiKey(); });
            }}
          >
            Delete my account
          </Button>
          <Button size="sm" onClick={clearApiKey}>Sign out</Button>
        </div>
        <div className="flex flex-wrap gap-2">
          <input className={field} type="password" value={newPw} onChange={(e) => setNewPw(e.target.value)} placeholder="New password (10+ characters)" aria-label="New password" autoComplete="new-password" />
          <Button size="sm" onClick={() => guard(async () => { await accountApi.changePassword(password, newPw); setNewPw(''); setPassword(''); setMsg('Password changed. Other sessions were signed out.'); })}>Change password</Button>
        </div>
        {codes.length > 0 && (
          <pre className="p-3 rounded-2xl border border-[var(--ln)] font-mono text-sm leading-7 select-all">{codes.join('\n')}</pre>
        )}
      </div>
      {msg && <p className="text-xs text-[var(--rest)]" role="status">{msg}</p>}
    </section>
  );
};
