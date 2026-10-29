import { useCallback, useEffect, useRef, useState } from 'react';
import { ApiError, UnauthorizedError } from '../../services/api';

/**
 * One fetch with the five states a security view must tell apart. A failed request is never turned into an empty list, a zero or a
 * green tick: it becomes `error`/`forbidden`, and any earlier good data is kept but labelled as not refreshed.
 */
export type Load<T> =
  | { status: 'loading' }
  | { status: 'forbidden'; message: string }
  | { status: 'error'; message: string; code: number | null }
  | { status: 'ready'; data: T; fetchedAt: number; refreshError: string | null };

export function describeError(e: unknown): { forbidden: boolean; message: string; code: number | null } {
  if (e instanceof UnauthorizedError) return { forbidden: true, message: 'Your sign-in or API key was not accepted. Sign in again.', code: 401 };
  if (e instanceof ApiError && e.status === 403) return { forbidden: true, message: 'You do not have permission to see this device’s security data.', code: 403 };
  // FastAPI answers an unknown route with exactly "Not Found"; our own handlers say "no such incident" / "no such evidence".
  if (e instanceof ApiError && e.status === 404 && e.message.trim().toLowerCase() === 'not found') return { forbidden: false, message: 'This server is older than this page and has no such view. Restart the Habitus services, then reload.', code: 404 };
  if (e instanceof ApiError && e.status === 404) return { forbidden: false, message: 'Not found. It may have been deleted or never existed for this device.', code: 404 };
  if (e instanceof ApiError && e.status === 429) return { forbidden: false, message: 'Too many requests. Wait a moment and try again.', code: 429 };
  if (e instanceof TypeError) return { forbidden: false, message: 'The server could not be reached. Check that it is running.', code: null };
  return { forbidden: false, message: e instanceof Error ? e.message : 'Something went wrong.', code: e instanceof ApiError ? e.status : null };
}

export function useSecurityData<T>(fetcher: (signal: AbortSignal) => Promise<T>, deps: readonly unknown[], refreshMs = 0): { load: Load<T>; reload: () => void } {
  const [load, setLoad] = useState<Load<T>>({ status: 'loading' });
  const [tick, setTick] = useState(0);
  const fetchRef = useRef(fetcher);
  fetchRef.current = fetcher;

  useEffect(() => {
    const ctl = new AbortController();
    let alive = true;
    const run = () =>
      fetchRef
        .current(ctl.signal)
        .then((data) => alive && setLoad({ status: 'ready', data, fetchedAt: Date.now(), refreshError: null }))
        .catch((e: unknown) => {
          if (!alive || (e instanceof DOMException && e.name === 'AbortError')) return;
          const d = describeError(e);
          setLoad((prev) =>
            prev.status === 'ready' && !d.forbidden
              ? { ...prev, refreshError: d.message }
              : d.forbidden
                ? { status: 'forbidden', message: d.message }
                : { status: 'error', message: d.message, code: d.code },
          );
        });
    setLoad((prev) => (prev.status === 'ready' ? prev : { status: 'loading' }));
    void run();
    const t = refreshMs > 0 ? window.setInterval(() => void run(), refreshMs) : 0;
    return () => {
      alive = false;
      ctl.abort();
      if (t) window.clearInterval(t);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, tick, refreshMs]);

  const reload = useCallback(() => setTick((n) => n + 1), []);
  return { load, reload };
}
