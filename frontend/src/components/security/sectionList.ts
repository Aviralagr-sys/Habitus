import { Boxes, Cpu, FileLock2, Gauge, HeartPulse, LayoutDashboard, Network, ScrollText, Settings2, ShieldCheck, Siren, Workflow } from 'lucide-react';
import type React from 'react';

export type SectionId = 'overview' | 'incidents' | 'coverage' | 'anomalies' | 'processes' | 'network' | 'events' | 'posture' | 'ransomware' | 'agent' | 'response' | 'config';

export const SECTIONS: { id: SectionId; label: string; Icon: React.ElementType }[] = [
  { id: 'overview', label: 'Overview', Icon: LayoutDashboard },
  { id: 'incidents', label: 'Incidents', Icon: Siren },
  { id: 'coverage', label: 'Threat coverage', Icon: ShieldCheck },
  { id: 'anomalies', label: 'Resource anomalies', Icon: Gauge },
  { id: 'processes', label: 'Processes', Icon: Cpu },
  { id: 'network', label: 'Network', Icon: Network },
  { id: 'events', label: 'Windows events', Icon: ScrollText },
  { id: 'posture', label: 'Posture', Icon: Boxes },
  { id: 'ransomware', label: 'Ransomware', Icon: FileLock2 },
  { id: 'agent', label: 'Agent health', Icon: HeartPulse },
  { id: 'response', label: 'Response', Icon: Workflow },
  { id: 'config', label: 'Configuration', Icon: Settings2 },
];
