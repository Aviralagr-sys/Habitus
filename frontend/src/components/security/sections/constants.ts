import { CheckCircle2, CircleAlert, CircleHelp, MinusCircle, OctagonAlert } from 'lucide-react';
import type React from 'react';
import type { Confidence, PostureStatus, SecuritySeverity } from '../../../types/api';

/** Everything the server sends is rendered as text by React. Links are the one exception, so only https is ever followed. */
export const safeUrl = (u: string | null | undefined): string | null => (u && /^https:\/\//i.test(u) ? u : null);

export const CONFIDENCE_TEXT: Record<Confidence, string> = { high: 'High confidence', medium: 'Medium confidence', low: 'Low confidence' };

export const POSTURE_STYLE: Record<PostureStatus, { Icon: React.ElementType; color: string; word: string }> = {
  healthy: { Icon: CheckCircle2, color: 'var(--sig)', word: 'Healthy' },
  warning: { Icon: CircleAlert, color: 'var(--amb)', word: 'Warning' },
  failed: { Icon: OctagonAlert, color: 'var(--rest)', word: 'Failed' },
  unknown: { Icon: CircleHelp, color: 'var(--mu)', word: 'Unknown' },
  unsupported: { Icon: MinusCircle, color: 'var(--mu)', word: 'Unsupported' },
};

export const SEV_ORDER: SecuritySeverity[] = ['critical', 'high', 'medium', 'low', 'info'];
