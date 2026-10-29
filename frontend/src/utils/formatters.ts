/**
 * Formats a duration in milliseconds into plain language (e.g., "1 h 38 min" or "42 s").
 * Never outputs raw seconds when minutes or hours apply.
 */
export function formatHumanDuration(durationMs: number): string {
  if (isNaN(durationMs) || durationMs < 0) return 'Just now';

  const totalSec = Math.floor(durationMs / 1000);
  if (totalSec < 60) return `${Math.max(1, totalSec)} s`;

  const totalMin = Math.floor(totalSec / 60);
  if (totalMin < 60) return `${totalMin} min`;

  const hours = Math.floor(totalMin / 60);
  const remainingMin = totalMin % 60;
  if (remainingMin === 0) return `${hours} h`;
  return `${hours} h ${remainingMin} min`;
}

/**
 * Formats bytes rate into human readable string (e.g., "12.4 KB/s", "3.2 MB/s")
 */
export function formatByteRate(bytesPerSec: number | null | undefined): string {
  if (bytesPerSec === null || bytesPerSec === undefined || isNaN(bytesPerSec)) {
    return '0 B/s';
  }
  if (bytesPerSec < 1024) {
    return `${Math.round(bytesPerSec)} B/s`;
  }
  const kb = bytesPerSec / 1024;
  if (kb < 1024) {
    return `${kb >= 10 ? Math.round(kb) : kb.toFixed(1)} KB/s`;
  }
  const mb = kb / 1024;
  return `${mb.toFixed(1)} MB/s`;
}

/**
 * Formats time string to user local time format
 */
export function formatLocalTime(isoStr: string | null | undefined): string {
  if (!isoStr) return 'Never';
  try {
    const dt = new Date(isoStr.replace(' ', 'T'));
    if (isNaN(dt.getTime())) return isoStr;
    return dt.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit', second: '2-digit' });
  } catch {
    return isoStr;
  }
}
