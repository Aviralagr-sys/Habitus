import React from 'react';
import { useTelemetry } from '../../hooks/useTelemetry';
import {
  Layers,
  Database,
  Cpu,
  Activity,
  Radio,
  CheckCircle2,
  GitBranch,
} from 'lucide-react';

export const AboutView: React.FC = () => {
  const { devices, selectedDevice } = useTelemetry();
  const activeDevice = devices.find((d) => d.device_id === selectedDevice) || devices[0];

  const pipelineStages = [
    {
      num: '01',
      title: 'Kernel Behavioral Sampling',
      desc: 'Local agent polls OS counters every 15 seconds by default (you can change it) across CPU core time, memory saturation, swap deltas, network throughput, disk IOPS, and socket connection states.',
      badge: '15 s by default',
      icon: Cpu,
    },
    {
      num: '02',
      title: 'Spool Buffer & Gap Detection',
      desc: 'Samples are committed to a non-volatile local SQLite spool before transmission. Monotonic sleep drift detection flags suspensions > 60s as gap markers without fake zero interpolation.',
      badge: 'Zero data loss',
      icon: Database,
    },
    {
      num: '03',
      title: '5-Minute Uniform Binning',
      desc: 'Aggregates raw 15s bursts into stationary 5-minute intervals. Missing intervals are explicitly marked None to preserve Fourier spectral integrity.',
      badge: '5-min buckets',
      icon: Layers,
    },
    {
      num: '04',
      title: 'Seasonal SARIMAX & STL Baselines',
      desc: 'Fits SARIMAX(1,0,0)x(1,0,0)_288 to capture diurnal daily cycles (288 bins/day). When baseline history is < 576 bins, the pipeline runs an hourly STL (s=12) fallback.',
      badge: 'Dual-tier baseline',
      icon: Activity,
    },
    {
      num: '05',
      title: 'Standardized Residual Deviance',
      desc: 'Computes forecast errors using rolling robust median and Median Absolute Deviation (1.4826 x MAD) without look-ahead bias, mapping excursions into [0, 1] via S(z) = 1 - exp(-|z|/c).',
      badge: 'Robust z-score',
      icon: Activity,
    },
    {
      num: '06',
      title: 'FFT Spectral Peak Ratio',
      desc: 'Calculates the dominant Fast Fourier Transform frequency peak relative to baseline spectral noise to isolate periodic beaconing, cryptomining, and cyclic CPU excursions.',
      badge: 'Frequency domain',
      icon: Radio,
    },
    {
      num: '07',
      title: 'Cross-Device Fleet Corroboration',
      desc: 'Correlates concurrent excursions across distinct fleet nodes to filter out distributed software updates and elevate isolated endpoint excursions.',
      badge: 'Consensus modifier',
      icon: GitBranch,
    },
  ];

  return (
    <div className="w-full max-w-6xl mx-auto px-6 py-12 md:py-16 space-y-20">
      {/* 1. Header Section */}
      <section className="space-y-4 pb-8 border-b border-[var(--ln)]">
        <div className="inline-flex items-center gap-2.5 px-3.5 py-1.5 rounded-full border border-[var(--ln)] bg-[var(--gl)] text-xs text-[var(--mu)] font-mono">
          <span className="w-2 h-2 rounded-full bg-[var(--sig)]" />
          <span>Runs on your own machine</span>
        </div>
        <h1 className="font-light text-[clamp(36px,5.5vw,68px)] leading-[1.0] tracking-[-0.04em] text-[var(--tx)] sora">
          About Habitus
        </h1>
        <p className="text-[var(--mu)] text-lg max-w-3xl leading-relaxed">
          Habitus watches this laptop in real time. It warns you when memory, CPU, disk, temperature or battery run low and tells you what to do, works out whether a spike came from your own work, and flags spikes that nothing explains as possible security threats. With your permission it also checks for signs of malware, ransomware and tampering, and keeps the evidence.
        </p>
      </section>

      {/* How an alert is decided */}
      <section aria-label="How alerts work" className="space-y-6">
        <h2 className="text-2xl font-light text-[var(--tx)] sora">How an alert is decided</h2>
        <ol className="grid grid-cols-1 md:grid-cols-4 gap-4">
          {[
            ['Watch', 'The agent samples the laptop every 15 seconds by default. The monitor checks each new reading against the limits on the Alerts page.'],
            ['Wait', 'A reading must stay past its limit for a few minutes, so a brief spike does not nag you.'],
            ['Explain', 'The cause is checked in order: your activity, your apps, Windows maintenance, then network connections.'],
            ['Advise or escalate', 'If your work or Windows explains it, you get steps to reduce it. If nothing does, it becomes a security alert.'],
          ].map(([t, d], i) => (
            <li key={t} className="p-5 rounded-[20px] border border-[var(--ln)] bg-[var(--gl)] space-y-2">
              <span className="text-xs font-mono text-[var(--sig)]">{String(i + 1).padStart(2, '0')}</span>
              <h3 className="text-base font-medium text-[var(--tx)] sora">{t}</h3>
              <p className="text-sm text-[var(--mu)] leading-relaxed">{d}</p>
            </li>
          ))}
        </ol>
      </section>

      {/* Security monitoring: facts here come from the privacy notice (security.py) and Security > Configuration */}
      <section aria-label="Security monitoring" className="space-y-6">
        <h2 className="text-2xl font-light text-[var(--tx)] sora">Security monitoring</h2>
        <p className="text-sm text-[var(--mu)] max-w-3xl leading-relaxed">
          It looks for harm that does not make the laptop slow. It is off until you press Allow on the Security page, and everything stays on the server you run.
        </p>
        <ul className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {[
            ['What it watches', 'Defender and the firewall, startup entries, programs listening for connections, Windows events, system settings, network settings, USB devices, administrator accounts and bursts of file changes that look like ransomware. Only counts, program names and yes/no facts: never file names, contents, passwords or traffic.'],
            ['From finding to incident', 'Fixed, open rules turn what it sees into findings. Findings and resource spikes that belong together within 30 minutes are grouped into one incident, with the evidence behind it and the steps to take.'],
            ['What it does about it', 'Nothing on its own. A sealed copy of the evidence is kept when a serious incident opens. Ending a program or starting a Defender scan is off until you switch it on, and each one needs your typed approval every time.'],
            ['What it cannot see', 'Only this laptop: not what traffic contains, other devices, or which program changed which file. The Windows Security log needs administrator rights. Where something cannot be read, the page says so instead of showing a green tick.'],
            ['How long it keeps things', 'Findings, incidents and evidence are deleted 30 days after they close, file-activity counts after 24 hours, and the log of your own actions after a year. You can delete everything stored for a device at any time.'],
            ['Check it yourself', 'Every number the page uses comes from the code and catalog files in the repository (Security, Configuration). The privacy notice lists exactly what is collected.'],
          ].map(([t, d]) => (
            <li key={t} className="p-5 rounded-[20px] border border-[var(--ln)] bg-[var(--gl)] space-y-2">
              <h3 className="text-base font-medium text-[var(--tx)] sora">{t}</h3>
              <p className="text-sm text-[var(--mu)] leading-relaxed">{d}</p>
            </li>
          ))}
        </ul>
      </section>

      {/* 2. Project Provenance & Live Data Guarantees */}
      <section className="grid grid-cols-1 md:grid-cols-3 gap-6">
        <div className="p-7 rounded-[26px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-xl space-y-3">
          <span className="text-xs font-mono uppercase text-[var(--sig)] tracking-wider block">Live Data Provenance</span>
          <h3 className="text-2xl font-light text-[var(--tx)] sora tabular-nums">
            {activeDevice ? activeDevice.samples.toLocaleString() : '—'} Samples
          </h3>
          <p className="text-xs text-[var(--mu)] leading-relaxed">
            Every number on screen comes from the agent running on <span className="font-mono text-[var(--tx)]">{activeDevice?.device_id || 'this laptop'}</span>. Nothing is simulated or pre-filled; when a reading is missing the page shows a dash.
          </p>
        </div>

        <div className="p-7 rounded-[26px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-xl space-y-3">
          <span className="text-xs font-mono uppercase text-[var(--vio)] tracking-wider block">Non-Anticipative Scoring</span>
          <h3 className="text-2xl font-light text-[var(--tx)] sora">
            Zero Look-Ahead Bias
          </h3>
          <p className="text-xs text-[var(--mu)] leading-relaxed">
            Residual standardisation and model estimation strictly utilize historical windows (t &lt; t_obs). Future observations never contaminate rolling baseline parameters.
          </p>
        </div>

        <div className="p-7 rounded-[26px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-xl space-y-3">
          <span className="text-xs font-mono uppercase text-[var(--amb)] tracking-wider block">Robust Scaling</span>
          <h3 className="text-2xl font-light text-[var(--tx)] sora">
            1.4826 &times; MAD
          </h3>
          <p className="text-xs text-[var(--mu)] leading-relaxed">
            Variance scaling uses Median Absolute Deviation rather than standard deviation (&sigma;), ensuring that outlier attacks do not artificially inflate the normal baseline scale.
          </p>
        </div>
      </section>

      {/* 3. The 7-Stage Time Series Detection Pipeline */}
      <section className="space-y-8">
        <div className="space-y-2">
          <h2 className="font-light text-[clamp(28px,4vw,44px)] tracking-[-0.03em] text-[var(--tx)] sora">
            Analytical Pipeline Architecture
          </h2>
          <p className="text-sm text-[var(--mu)] max-w-2xl">
            From raw kernel hardware counters to calibrated composite anomaly scores:
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
          {pipelineStages.map((stage) => {
            const Icon = stage.icon;
            return (
              <div
                key={stage.num}
                className="p-7 rounded-[26px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-md space-y-4 hover:border-[var(--tx)]/30 transition-all flex flex-col justify-between"
              >
                <div className="space-y-3">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-xs text-[var(--mu)]">{stage.num}</span>
                    <span className="px-2.5 py-0.5 rounded-full text-[10px] font-mono border border-[var(--ln)] text-[var(--mu)] bg-[var(--gl)]">
                      {stage.badge}
                    </span>
                  </div>
                  <div className="w-10 h-10 rounded-2xl border border-[var(--ln)] bg-[var(--gl)] flex items-center justify-center text-[var(--tx)]">
                    <Icon className="w-5 h-5 text-[var(--sig)]" />
                  </div>
                  <h3 className="text-lg font-normal text-[var(--tx)] sora">{stage.title}</h3>
                  <p className="text-xs text-[var(--mu)] leading-relaxed">{stage.desc}</p>
                </div>
              </div>
            );
          })}
        </div>
      </section>

      {/* 4. Mathematical Formulations & Evidence Fusion */}
      <section className="p-8 md:p-10 rounded-[32px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-2xl space-y-8">
        <div className="space-y-2">
          <h2 className="text-2xl font-light text-[var(--tx)] sora">
            Composite Evidence Fusion Formulation
          </h2>
          <p className="text-xs text-[var(--mu)]">
            Analytical synthesis of forecast deviance and spectral periodicity
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-8 text-xs leading-relaxed text-[var(--mu)]">
          <div className="space-y-3 p-6 rounded-2xl border border-[var(--ln)] bg-[var(--bg)]/50">
            <h4 className="font-medium text-sm text-[var(--tx)] sora">1. Exponential Excursion Transform</h4>
            <div className="p-3 rounded-xl bg-[var(--bg)] border border-[var(--ln)] font-mono text-[11px] text-[var(--sig)] select-all">
              S(z) = 1.0 - exp(-|z| / c), where c = 4.0
            </div>
            <p>
              Replaces rigid 3-sigma clamping with an asymptotic monotonic mapping. Accurately differentiates mild excursions (|z| = 5 &rarr; 0.714) from extreme excursions (|z| = 26 &rarr; 0.999).
            </p>
          </div>

          <div className="space-y-3 p-6 rounded-2xl border border-[var(--ln)] bg-[var(--bg)]/50">
            <h4 className="font-medium text-sm text-[var(--tx)] sora">2. Weighted Evidence Composite</h4>
            <div className="p-3 rounded-xl bg-[var(--bg)] border border-[var(--ln)] font-mono text-[11px] text-[var(--vio)] select-all">
              Score = w_z &times; S(z) + w_p &times; FFT_Peak_Strength
            </div>
            <p>
              Fuses statistical forecast deviation with periodic frequency concentration. Inbound throughput excursions default to investigation tier unless corroborated by outbound transfer, connection novelty, or multi-node consensus.
            </p>
          </div>
        </div>
      </section>

      {/* 5. Hardening & Security Standards */}
      <section className="space-y-6">
        <h2 className="text-2xl font-light text-[var(--tx)] sora">
          Security &amp; Operational Guardrails
        </h2>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
          <div className="p-5 rounded-2xl border border-[var(--ln)] bg-[var(--gl)] space-y-2">
            <div className="flex items-center gap-2 text-[var(--sig)] text-sm font-medium">
              <CheckCircle2 className="w-4 h-4" />
              <span>Security Headers</span>
            </div>
            <p className="text-xs text-[var(--mu)] leading-relaxed">
              X-Content-Type-Options: nosniff, X-Frame-Options: DENY, and Strict Referrer Policies on all endpoints.
            </p>
          </div>

          <div className="p-5 rounded-2xl border border-[var(--ln)] bg-[var(--gl)] space-y-2">
            <div className="flex items-center gap-2 text-[var(--sig)] text-sm font-medium">
              <CheckCircle2 className="w-4 h-4" />
              <span>Constant-Time Auth</span>
            </div>
            <p className="text-xs text-[var(--mu)] leading-relaxed">
              Master admin tokens verified with secrets.compare_digest; client nodes authenticated via SHA-256 hashes.
            </p>
          </div>

          <div className="p-5 rounded-2xl border border-[var(--ln)] bg-[var(--gl)] space-y-2">
            <div className="flex items-center gap-2 text-[var(--sig)] text-sm font-medium">
              <CheckCircle2 className="w-4 h-4" />
              <span>Secret Redaction</span>
            </div>
            <p className="text-xs text-[var(--mu)] leading-relaxed">
              Service logs pass through automated regex masking to prevent token leakage in transit.
            </p>
          </div>

          <div className="p-5 rounded-2xl border border-[var(--ln)] bg-[var(--gl)] space-y-2">
            <div className="flex items-center gap-2 text-[var(--sig)] text-sm font-medium">
              <CheckCircle2 className="w-4 h-4" />
              <span>Atomic WAL Backups</span>
            </div>
            <p className="text-xs text-[var(--mu)] leading-relaxed">
              Backups execute through SQLite WAL checkpointing with zero risk of database corruption or file lock conflicts.
            </p>
          </div>
        </div>
      </section>

      {/* 6. Footer */}
      <footer className="pt-8 border-t border-[var(--ln)] flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-[var(--mu)]">
        <span>Habitus</span>
        <span>Your data stays on the server you run</span>
      </footer>
    </div>
  );
};
