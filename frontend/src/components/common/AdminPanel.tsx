import React, { useCallback, useEffect, useState } from 'react';
import { adminApi, type AdminInvite, type AdminStatus, type AdminUser } from '../../services/api';
import { useAuth } from '../../hooks/useAuth';
import { Button } from './Button';

const field = 'px-4 py-2 text-sm bg-[var(--gl)] border border-[var(--ln)] rounded-full text-[var(--tx)] focus:outline-none focus:border-[var(--vio)]';

/** Administrator tools (signed in with the admin key): invite people, disable or re-enable accounts. */
export const AdminPanel: React.FC = () => {
  const { apiKey } = useAuth();
  const [users, setUsers] = useState<AdminUser[]>([]);
  const [invites, setInvites] = useState<AdminInvite[]>([]);
  const [status, setStatus] = useState<AdminStatus | null>(null);
  const [note, setNote] = useState('');
  const [adopt, setAdopt] = useState(false);
  const [fresh, setFresh] = useState('');
  const [msg, setMsg] = useState('');

  const load = useCallback(() => {
    adminApi.users(apiKey).then(setUsers).catch(() => undefined);
    adminApi.invites(apiKey).then(setInvites).catch(() => undefined);
    adminApi.status(apiKey).then(setStatus).catch(() => setStatus(null));
  }, [apiKey]);
  useEffect(load, [load]);

  const guard = async (fn: () => Promise<void>) => {
    setMsg('');
    try { await fn(); } catch (e) { setMsg(e instanceof Error ? e.message : 'Something went wrong'); }
  };
  const open = invites.filter((i) => !i.used_at);

  return (
    <section className="p-6 rounded-[28px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-xl space-y-4" aria-label="Administration">
      <h2 className="text-xl font-normal text-[var(--tx)] sora">People</h2>
      <p className="text-xs text-[var(--mu)] leading-relaxed">
        Anyone can sign up unless the server sets TELEMETRY_REQUIRE_INVITE=1. An invite code works once and expires in 7 days. &ldquo;Share original data&rdquo; is for the owner&apos;s own account only: it shows the data this server collected before accounts existed.
      </p>
      <div className="flex flex-wrap gap-2 items-center">
        <input className={field} value={note} onChange={(e) => setNote(e.target.value)} placeholder="Who is it for?" aria-label="Invite note" maxLength={100} />
        <label className="flex items-center gap-2 text-xs text-[var(--mu)]"><input type="checkbox" checked={adopt} onChange={(e) => setAdopt(e.target.checked)} /> Share original data</label>
        <Button size="sm" onClick={() => guard(async () => { setFresh((await adminApi.createInvite(apiKey, note, adopt)).invite); setNote(''); load(); })}>Create invite</Button>
      </div>
      {fresh && <pre className="p-3 rounded-2xl border border-[var(--ln)] font-mono text-xs break-all select-all">{fresh}</pre>}
      {status && (
        <p className="text-xs text-[var(--mu)] leading-relaxed" aria-label="Server status">
          Server since {new Date(status.since).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })} · {status.requests} requests · {status.errors_5xx} server errors{status.last_5xx ? ` (last: ${status.last_5xx.path})` : ''} · {status.rejected_429} rate-limited · {status.users} account(s), {status.users_disabled} disabled · accounts backup {status.last_backup ? status.last_backup.replace('accounts-', '').replace('.db', '') : 'none yet'}
        </p>
      )}
      <p className="text-xs text-[var(--mu)]">{open.length} unused invite(s).</p>
      <ul className="text-xs text-[var(--mu)] space-y-1">
        {users.map((u) => (
          <li key={u.id} className="flex items-center justify-between gap-3">
            <span>{u.name ? `${u.name} · ` : ''}{u.email}{u.phone ? ` · ${u.phone}` : ''} · joined {u.created.slice(0, 10)}{u.adopt_legacy ? ' · owner' : ''}{u.disabled ? ' · DISABLED' : ''}</span>
            <Button size="sm" onClick={() => guard(async () => { await adminApi.setDisabled(apiKey, u.id, !u.disabled); load(); })}>{u.disabled ? 'Enable' : 'Disable'}</Button>
          </li>
        ))}
      </ul>
      {msg && <p className="text-xs text-[var(--rest)]" role="status">{msg}</p>}
    </section>
  );
};
