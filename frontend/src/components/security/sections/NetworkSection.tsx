import React from 'react';
import { card } from '../../views/ActivityView';
import { SeverityPill } from '../parts';
import { Chip, Empty, Limits, Mono, Table } from './Shared';
import { Frame, H2, Note } from './Frame';
import { useSecurityData } from '../useSecurityData';
import { telemetryApi } from '../../../services/api';
import type { NetworkView } from '../../../types/api';
import { Wifi } from 'lucide-react';

export const NetworkSection: React.FC<{ apiKey: string; device: string; refreshKey: number }> = ({ apiKey, device, refreshKey }) => {
  const { load, reload } = useSecurityData<NetworkView>((s) => telemetryApi.getSecurityView<NetworkView>(apiKey, 'network', device, s), [apiKey, device, refreshKey], 30000);
  return (
    <Frame load={load} reload={reload} label="network activity">
      {(d) => (
        <>
          <H2 hint="What this laptop's network settings and connections look like. Traffic content, volume and DNS queries are never read, and other devices on your network are not visible.">Network activity</H2>

          <section className={`${card} p-5`} aria-label="Network settings">
            <h3 className="text-base font-semibold sora text-[var(--tx)]">Network settings</h3>
            {d.settings === null ? (
              <div className="mt-3"><Empty title="Settings were not read">The network reader did not report. This is “not known”, not “unchanged”.</Empty></div>
            ) : (
              <div className="mt-3 flex flex-wrap gap-2">
                <Chip label="Gateway" value={d.settings.gateway_ip ?? 'none'} />
                <Chip label="Gateway fingerprint" value={d.gateway_fingerprint ?? 'none'} />
                <Chip label="DNS servers" value={d.settings.dns?.length ? d.settings.dns.join(', ') : 'none'} />
                <Chip label="Proxy" value={d.settings.proxy ?? 'unknown'} />
                <Chip label="VPN" value={d.settings.vpn ? 'yes' : 'no'} />
                <Chip label="Wi-Fi" value={d.settings.wifi ? 'yes' : 'no'} />
              </div>
            )}
          </section>

          <section className={`${card} p-5`} aria-label="Connections">
            <h3 className="text-base font-semibold sora text-[var(--tx)]">Connections</h3>
            {d.connections === null ? (
              <div className="mt-3"><Empty title="Connections were not read" /></div>
            ) : (
              <div className="mt-3 flex flex-wrap gap-2">
                <Chip label="Established" value={d.connections.established} />
                <Chip label="To public addresses" value={d.connections.outbound_public} />
                <Chip label="Distinct public hosts" value={d.connections.distinct_public_hosts} />
                <Chip label="Accepting from outside" value={d.connections.listening_exposed} />
              </div>
            )}
            {d.top.length > 0 && (
              <div className="mt-4"><Table head={['Program', 'Connections', 'Distinct hosts']} caption="Programs with the most connections">{d.top.map((t) => <tr key={t.proc}><td className="py-2 pr-4"><Mono>{t.proc}</Mono></td><td className="py-2 pr-4 tabular-nums">{t.n}</td><td className="py-2 pr-4 tabular-nums">{t.hosts}</td></tr>)}</Table></div>
            )}
          </section>

          <section className={`${card} p-5`} aria-label="Unusual outbound connections">
            <h3 className="text-base font-semibold sora text-[var(--tx)]">Unusual outbound connections</h3>
            <p className="mt-0.5 text-sm text-[var(--mu)]">Only programs running from Temp/Downloads or with an invalid signature are listed with a destination.</p>
            {d.outbound.length === 0 ? <div className="mt-3"><Empty title={d.settings_status === 'ok' ? 'None seen' : 'Not known'}>{d.settings_status === 'ok' ? 'No suspicious program was seen connecting out on the last check.' : 'The network reader did not report.'}</Empty></div> : (
              <div className="mt-3"><Table head={['Program', 'Destination', 'Port', 'Run from', 'Signature']} caption="Unusual outbound connections">{d.outbound.map((o) => <tr key={`${o.proc}-${o.dest}-${o.port}`}><td className="py-2 pr-4"><Mono>{o.proc}</Mono></td><td className="py-2 pr-4"><Mono>{o.dest}</Mono></td><td className="py-2 pr-4 tabular-nums">{o.port}</td><td className="py-2 pr-4">{o.loc.replace(/_/g, ' ')}</td><td className="py-2 pr-4">{o.sig}</td></tr>)}</Table></div>
            )}
          </section>

          <section className={`${card} p-5`} aria-label="Programs accepting connections">
            <h3 className="text-base font-semibold sora text-[var(--tx)]">Programs accepting connections from other computers</h3>
            {d.listeners === null ? <div className="mt-3"><Empty title="Listeners were not read" /></div> : d.listeners.length === 0 ? <div className="mt-3"><Empty title="None">No program is accepting connections from outside this laptop.</Empty></div> : (
              <div className="mt-3"><Table head={['Program', 'Port', 'Run from', 'Signature']} caption="Exposed listeners">{d.listeners.map((l) => <tr key={`${l.proc}-${l.port}`}><td className="py-2 pr-4"><Mono>{l.proc}</Mono></td><td className="py-2 pr-4 tabular-nums">{l.port}</td><td className="py-2 pr-4">{l.loc.replace(/_/g, ' ')}</td><td className="py-2 pr-4">{l.sig}</td></tr>)}</Table></div>
            )}
          </section>

          {d.beacons && d.beacons.length > 0 && (
            <Note tone="warn" icon={<Wifi className="w-4 h-4" />}><strong>Calling the same server at fixed intervals:</strong> {d.beacons.map((b) => `${b.proc} → ${b.dest}:${b.port} every ~${Math.round(b.interval_s)} s`).join('; ')}. Regular updates also look like this.</Note>
          )}

          <section aria-label="Network findings" className="space-y-2">
            <h3 className="text-base font-semibold sora text-[var(--tx)]">Network findings</h3>
            {d.findings.length === 0 ? <Empty title={d.state === 'ok' ? 'No network finding is open' : 'Nothing known'} /> : d.findings.map((f) => (
              <div key={f.id} className={`${card} p-4`}><div className="flex flex-wrap items-center gap-2"><SeverityPill severity={f.severity} /><span className="text-sm font-medium text-[var(--tx)]">{f.title}</span></div><p className="mt-1 text-sm text-[var(--mu)]">{f.summary}</p></div>
            ))}
          </section>
          <Limits items={d.limits} />
        </>
      )}
    </Frame>
  );
};
