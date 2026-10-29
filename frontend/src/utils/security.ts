import type { SecuritySeverity, SecurityOverview } from '../types/api';

export const SEVERITY_LABEL: Record<SecuritySeverity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  info: 'Info',
};

/** Fixed hues, and every pill also carries its word, so colour is never the only signal. */
export const SEVERITY_COLOR: Record<SecuritySeverity, string> = {
  critical: '#ff4d6a',
  high: 'var(--rest)',
  medium: 'var(--amb)',
  low: '#38bdf8',
  info: 'var(--mu)',
};

export const LEVEL_TEXT: Record<SecurityOverview['level'], { headline: string; detail: string; color: string }> = {
  good: {
    headline: 'Nothing suspicious found',
    detail: 'This is an early-warning check, not antivirus. Keep Windows Defender on.',
    color: 'var(--sig)',
  },
  attention: {
    headline: 'A few things to look at',
    detail: 'Nothing urgent, but some protections are weaker than they should be or something new needs a look.',
    color: 'var(--amb)',
  },
  at_risk: {
    headline: 'Needs your attention now',
    detail: 'At least one serious finding is open. The steps under each one say what to do.',
    color: 'var(--rest)',
  },
};

export const AUDIT_TEXT: Record<string, string> = {
  allow: 'You allowed security monitoring',
  turn_off: 'You turned security monitoring off',
  acknowledge: 'You acknowledged a finding',
  safe: 'You marked a finding as safe',
  reopen: 'You reopened a finding',
  delete_data: 'You deleted the stored security data',
};

/** Made-up values, real shape: this is the structure the sampler sends and the server stores. */
export const SECURITY_EXAMPLE = `{
  "posture": {
    "defender_realtime": true,
    "defender_sig_age_days": 1,
    "firewall": { "domain": true, "private": true, "public": true },
    "rdp_enabled": false
  },
  "persistence": [
    { "kind": "run_key", "name": "Spotify", "exe": "Spotify.exe", "loc": "user_profile", "sig": "signed" }
  ],
  "listeners": [
    { "port": 5040, "exposed": false, "proc": "svchost.exe", "loc": "system", "sig": "microsoft" }
  ],
  "chains": [ { "parent": "WINWORD.EXE", "child": "powershell.exe" } ],
  "beacons": [],
  "defender_events": [],
  "failed_logons": 0
}`;
