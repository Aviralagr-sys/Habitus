import React, { useRef } from 'react';
import { AgentSection } from './sections/AgentSection';
import { AnomaliesSection } from './sections/AnomaliesSection';
import { ConfigSection } from './sections/ConfigSection';
import { CoverageSection } from './sections/CoverageSection';
import { EventsSection } from './sections/EventsSection';
import { IncidentsSection } from './sections/IncidentsSection';
import { NetworkSection } from './sections/NetworkSection';
import { SectionBoundary } from './SectionBoundary';
import { SECTIONS } from './sectionList';
import type { SectionId } from './sectionList';
import { PostureSection } from './sections/PostureSection';
import { ProcessesSection } from './sections/ProcessesSection';
import { RansomwareSection } from './sections/RansomwareSection';
import { ResponseSection } from './sections/ResponseSection';


export const SectionNav: React.FC<{ section: SectionId; onSelect: (s: SectionId) => void }> = ({ section, onSelect }) => {
  const refs = useRef<Record<string, HTMLButtonElement | null>>({});
  const move = (e: React.KeyboardEvent, i: number) => {
    const next = e.key === 'ArrowRight' ? (i + 1) % SECTIONS.length : e.key === 'ArrowLeft' ? (i - 1 + SECTIONS.length) % SECTIONS.length : e.key === 'Home' ? 0 : e.key === 'End' ? SECTIONS.length - 1 : -1;
    if (next < 0) return;
    e.preventDefault();
    onSelect(SECTIONS[next].id);
    refs.current[SECTIONS[next].id]?.focus();
  };
  return (
    <nav aria-label="Security sections">
      <div role="tablist" aria-label="Security sections" className="flex flex-wrap gap-1 p-1.5 rounded-[22px] border border-[var(--ln)] bg-[var(--gl)]">
        {SECTIONS.map(({ id, label, Icon }, i) => (
          <button
            key={id}
            ref={(el) => { refs.current[id] = el; }}
            role="tab"
            id={`sec-tab-${id}`}
            aria-selected={section === id}
            aria-controls="sec-panel"
            tabIndex={section === id ? 0 : -1}
            onKeyDown={(e) => move(e, i)}
            onClick={() => onSelect(id)}
            className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full text-sm font-medium border-none cursor-pointer whitespace-nowrap ${section === id ? 'bg-[var(--tx)] text-[var(--bg)]' : 'bg-transparent text-[var(--mu)] hover:text-[var(--tx)]'}`}
          >
            <Icon className="w-4 h-4" aria-hidden="true" />
            {label}
          </button>
        ))}
      </div>
    </nav>
  );
};

interface BodyProps { section: SectionId; apiKey: string; device: string; refreshKey: number; incidentId: number | null; setIncidentId: (id: number | null) => void }

export const SectionBody: React.FC<BodyProps> = ({ section, apiKey, device, refreshKey, incidentId, setIncidentId }) => {
  const p = { apiKey, device, refreshKey };
  return (
    <div id="sec-panel" role="tabpanel" aria-labelledby={`sec-tab-${section}`} tabIndex={-1}>
      <SectionBoundary key={section} name={section}>
      {section === 'incidents' && <IncidentsSection {...p} openId={incidentId} onOpen={setIncidentId} />}
      {section === 'coverage' && <CoverageSection {...p} />}
      {section === 'anomalies' && <AnomaliesSection {...p} />}
      {section === 'processes' && <ProcessesSection {...p} />}
      {section === 'network' && <NetworkSection {...p} />}
      {section === 'events' && <EventsSection {...p} />}
      {section === 'posture' && <PostureSection {...p} />}
      {section === 'ransomware' && <RansomwareSection {...p} />}
      {section === 'agent' && <AgentSection {...p} />}
      {section === 'response' && <ResponseSection {...p} />}
      {section === 'config' && <ConfigSection apiKey={apiKey} />}
      </SectionBoundary>
    </div>
  );
};

