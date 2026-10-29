import React, { useState, useEffect, useMemo } from 'react';
import { useTelemetry } from '../../hooks/useTelemetry';
import { Drawer } from '../common/Drawer';
import { Button } from '../common/Button';
import { EmptyState } from '../common/EmptyState';
import { formatLocalTime } from '../../utils/formatters';
import {
  Search,
  Plus,
  Play,
  Square,
  Timer,
  Trash2,
} from 'lucide-react';

const ACTIVITY_CATEGORIES = [
  'compile/build',
  'ML training',
  'download',
  'video call',
  'gaming',
  'software update',
  'backup',
  'idle',
  'other',
] as const;

type ActivityCategory = (typeof ACTIVITY_CATEGORIES)[number];

const MAX_NOTE_CHARS = 1000;

// The server stores notes as JSON ({"notes": "...", "source": ...}); show only the text, capped so one huge note cannot stretch the page.
const noteText = (raw: string): string => {
  let text = raw;
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed.notes === 'string') text = parsed.notes;
  } catch {
    /* plain text note */
  }
  return text.length > 400 ? `${text.slice(0, 400)}… (${text.length.toLocaleString()} characters)` : text;
};

export const EventsView: React.FC = () => {
  const { selectedDevice, devices, events, registerEvent, deleteEvent } = useTelemetry();
  const [deletingId, setDeletingId] = useState<number | null>(null);
  const [confirmId, setConfirmId] = useState<number | null>(null);

  // Search & Filter
  const [searchQuery, setSearchQuery] = useState('');
  const [labelFilter, setLabelFilter] = useState<'all' | 'attack' | 'legit'>('all');

  // Drawer Create / Edit State
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [name, setName] = useState('');
  const [label, setLabel] = useState<'attack' | 'legit'>('attack');
  const [source, setSource] = useState<'simulated' | 'manual_activity' | 'real_incident'>('simulated');
  const [category] = useState<ActivityCategory>('other');
  const [targetDevice, setTargetDevice] = useState<string>(selectedDevice || '*');
  const [startTs, setStartTs] = useState('');
  const [endTs, setEndTs] = useState('');
  const [notes, setNotes] = useState('');
  const [allowOverlap] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');

  // Activity Journal Live Tracker State
  const [isTracking, setIsTracking] = useState(false);
  const [journalCategory, setJournalCategory] = useState<ActivityCategory>('compile/build');
  const [journalName, setJournalName] = useState('');
  const [trackingStartMs, setTrackingStartMs] = useState<number | null>(null);
  const [elapsedSeconds, setElapsedSeconds] = useState(0);

  // Timer tick effect
  useEffect(() => {
    let interval: number;
    if (isTracking && trackingStartMs) {
      interval = window.setInterval(() => {
        setElapsedSeconds(Math.floor((Date.now() - trackingStartMs) / 1000));
      }, 1000);
    }
    return () => clearInterval(interval);
  }, [isTracking, trackingStartMs]);

  const handleStartJournal = () => {
    setTrackingStartMs(Date.now());
    setIsTracking(true);
    setElapsedSeconds(0);
  };

  const handleStopJournal = async () => {
    if (!trackingStartMs) return;
    const endMs = Date.now();
    const eventName = journalName.trim() || `${journalCategory} session`;

    setIsTracking(false);
    setSubmitting(true);

    try {
      await registerEvent({
        device_id: selectedDevice || '*',
        name: eventName,
        label: 'legit',
        start_ts: new Date(trackingStartMs).toISOString(),
        end_ts: new Date(endMs).toISOString(),
        notes: `Recorded via live activity journal timer. Category: ${journalCategory}.`,
        source: 'manual_activity',
        category: journalCategory,
        allow_overlap: true,
      });
      setJournalName('');
      setTrackingStartMs(null);
      setElapsedSeconds(0);
    } finally {
      setSubmitting(false);
    }
  };

  const handleCreateSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) {
      setErrorMsg('Event name is required (3–80 characters)');
      return;
    }
    if (!startTs || !endTs) {
      setErrorMsg('Start and end timestamps are required');
      return;
    }

    const startMs = new Date(startTs).getTime();
    const endMs = new Date(endTs).getTime();
    if (endMs <= startMs) {
      setErrorMsg('End timestamp must be strictly after start timestamp');
      return;
    }

    setSubmitting(true);
    setErrorMsg('');

    try {
      const success = await registerEvent({
        device_id: targetDevice,
        name: name.trim(),
        label,
        start_ts: new Date(startTs).toISOString(),
        end_ts: new Date(endTs).toISOString(),
        notes: notes.trim(),
        source,
        category,
        allow_overlap: allowOverlap,
      });

      if (success) {
        setDrawerOpen(false);
        setName('');
        setNotes('');
        setStartTs('');
        setEndTs('');
      } else {
        setErrorMsg('Failed to save label. Ensure API key is authorized.');
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Error registering event.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleDelete = async (id: number) => {
    setDeletingId(id);
    try {
      await deleteEvent(id);
    } finally {
      setDeletingId(null);
      setConfirmId(null);
    }
  };

  const filteredEvents = useMemo(() => {
    return events.filter((ev) => {
      if (labelFilter !== 'all' && ev.label !== labelFilter) return false;
      if (searchQuery.trim()) {
        const query = searchQuery.toLowerCase();
        return (
          ev.name.toLowerCase().includes(query) ||
          ev.device_id.toLowerCase().includes(query) ||
          (ev.notes && noteText(ev.notes).toLowerCase().includes(query))
        );
      }
      return true;
    });
  }, [events, labelFilter, searchQuery]);

  const formatTimerClock = (sec: number) => {
    const m = Math.floor(sec / 60);
    const s = sec % 60;
    return `${m.toString().padStart(2, '0')}:${s.toString().padStart(2, '0')}`;
  };

  return (
    <div className="w-full max-w-5xl mx-auto px-6 py-12 md:py-16 space-y-16">
      {/* Header */}
      <section className="flex flex-col md:flex-row items-start md:items-center justify-between gap-6 pb-8 border-b border-[var(--ln)]">
        <div className="space-y-3">
          <h1 className="font-light text-[clamp(32px,5vw,56px)] leading-[1.05] tracking-[-0.035em] text-[var(--tx)] sora">
            Events and labels
          </h1>
          <p className="text-[var(--mu)] text-lg max-w-2xl leading-relaxed">
            Mark a stretch of time as an attack or as normal activity you know about, such as a build, a game or an update.
          </p>
          <p className="text-sm text-[var(--mu)] max-w-2xl leading-relaxed">
            Optional. Day-to-day monitoring doesn't need it: Activity works out what you were doing on its own. Labels are only the answer key used to
            measure how well the detectors tell the two apart, so they must come from you, not from the detectors' own guesses.
          </p>
        </div>

        <Button onClick={() => setDrawerOpen(true)} variant="main" size="md">
          <Plus className="w-4 h-4" />
          <span>Create label</span>
        </Button>
      </section>

      {/* Manual activity timer: optional now that alerts name the cause automatically. Folded away by default. */}
      <details className="rounded-[24px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-md">
        <summary className="cursor-pointer list-none px-8 py-5 flex items-center justify-between gap-4 text-sm text-[var(--tx)]">
          <span className="flex items-center gap-2"><Timer className="w-4 h-4 text-[var(--sig)]" />Manual activity timer (optional)</span>
          {isTracking && <span className="font-mono text-[var(--sig)]">Recording {formatTimerClock(elapsedSeconds)}</span>}
        </summary>
      <section className="px-8 pb-8 space-y-6">
        <div className="flex items-center justify-between gap-4 flex-wrap">
          <div>
            <h2 className="text-xl font-normal text-[var(--tx)] sora flex items-center gap-2">
              <span>Activity timer</span>
            </h2>
            <p className="text-sm text-[var(--mu)] mt-1">
              Start it before something heavy (a build, a game, a download) and stop it afterwards. The window is saved as a normal-activity label.
            </p>
          </div>

          {isTracking && (
            <div className="flex items-center gap-3 px-4 py-2 rounded-full border border-[var(--sig)] bg-[var(--sig)]/10 text-[var(--sig)] font-mono text-sm">
              <span className="w-2.5 h-2.5 rounded-full bg-[var(--sig)] animate-ping" />
              <span>Recording: {formatTimerClock(elapsedSeconds)}</span>
            </div>
          )}
        </div>

        <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-3">
          <select
            value={journalCategory}
            onChange={(e) => setJournalCategory(e.target.value as ActivityCategory)}
            disabled={isTracking}
            className="px-4 py-2.5 rounded-full border border-[var(--ln)] bg-[var(--gl)] text-sm text-[var(--tx)] focus:outline-none focus:border-[var(--vio)] cursor-pointer"
          >
            {ACTIVITY_CATEGORIES.map((cat) => (
              <option key={cat} value={cat} className="bg-[var(--bg)]">
                {cat}
              </option>
            ))}
          </select>

          <input
            type="text"
            value={journalName}
            onChange={(e) => setJournalName(e.target.value)}
            disabled={isTracking}
            placeholder="Description (e.g. Building client bundle)"
            className="flex-1 px-4 py-2.5 rounded-full border border-[var(--ln)] bg-[var(--gl)] text-sm text-[var(--tx)] placeholder:text-[var(--mu)] focus:outline-none focus:border-[var(--vio)]"
          />

          {isTracking ? (
            <button
              onClick={handleStopJournal}
              disabled={submitting}
              className="px-6 py-2.5 rounded-full bg-[var(--rest)] text-white text-sm font-medium flex items-center justify-center gap-2 cursor-pointer hover:opacity-90 border-none transition-all"
            >
              <Square className="w-4 h-4 fill-current" />
              <span>Stop activity</span>
            </button>
          ) : (
            <button
              onClick={handleStartJournal}
              className="px-6 py-2.5 rounded-full bg-[var(--tx)] text-[var(--bg)] text-sm font-medium flex items-center justify-center gap-2 cursor-pointer hover:opacity-90 border-none transition-all"
            >
              <Play className="w-4 h-4 fill-current" />
              <span>Start activity</span>
            </button>
          )}
        </div>
      </section>
      </details>

      {/* Filter and Search Bar */}
      <section className="space-y-6">
        <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-4">
          {/* Search */}
          <div className="relative flex-1 max-w-md">
            <Search className="w-4 h-4 text-[var(--mu)] absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search labels..."
              className="w-full pl-10 pr-4 py-2.5 rounded-full border border-[var(--ln)] bg-[var(--gl)] text-sm text-[var(--tx)] placeholder:text-[var(--mu)] focus:outline-none focus:border-[var(--vio)]"
            />
          </div>

          {/* Filter Pills */}
          <div className="inline-flex p-1 rounded-full border border-[var(--ln)] bg-[var(--gl)] flex-none">
            <button
              onClick={() => setLabelFilter('all')}
              className={`px-3.5 py-1.5 rounded-full text-xs font-medium border-none cursor-pointer ${
                labelFilter === 'all'
                  ? 'bg-[var(--tx)] text-[var(--bg)]'
                  : 'text-[var(--mu)] bg-transparent hover:text-[var(--tx)]'
              }`}
            >
              All ({events.length})
            </button>
            <button
              onClick={() => setLabelFilter('attack')}
              className={`px-3.5 py-1.5 rounded-full text-xs font-medium border-none cursor-pointer ${
                labelFilter === 'attack'
                  ? 'bg-[var(--tx)] text-[var(--bg)]'
                  : 'text-[var(--mu)] bg-transparent hover:text-[var(--tx)]'
              }`}
            >
              Attacks ({events.filter((e) => e.label === 'attack').length})
            </button>
            <button
              onClick={() => setLabelFilter('legit')}
              className={`px-3.5 py-1.5 rounded-full text-xs font-medium border-none cursor-pointer ${
                labelFilter === 'legit'
                  ? 'bg-[var(--tx)] text-[var(--bg)]'
                  : 'text-[var(--mu)] bg-transparent hover:text-[var(--tx)]'
              }`}
            >
              Legit ({events.filter((e) => e.label === 'legit').length})
            </button>
          </div>
        </div>

        {/* Hairline Events Table */}
        {filteredEvents.length === 0 ? (
          events.length > 0 ? (
            <EmptyState title="No labels match" message="Clear the search or pick All to see every label." />
          ) : (
            <EmptyState
              title="No labeled events found"
              message="Labels are optional. Use Create label, or the timer above, to mark a window you know about."
            />
          )
        ) : (
          <div className="divide-y divide-[var(--ln)] border-y border-[var(--ln)]">
            {filteredEvents.map((ev) => (
              <div
                key={ev.id}
                className="py-5 px-3 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 transition-colors hover:bg-[var(--gl)]/30"
              >
                <div className="space-y-1.5 min-w-0 flex-1 break-words [overflow-wrap:anywhere]">
                  <div className="flex items-center gap-3">
                    <span
                      className={`px-2.5 py-0.5 rounded-full text-xs font-medium uppercase tracking-wider ${
                        ev.label === 'attack'
                          ? 'bg-[var(--rest)]/15 text-[var(--rest)] border border-[var(--rest)]/30'
                          : 'bg-[var(--sig)]/15 text-[var(--sig)] border border-[var(--sig)]/30'
                      }`}
                    >
                      {ev.label}
                    </span>
                    <h3 className="text-base font-normal text-[var(--tx)] sora truncate">
                      {ev.name}
                    </h3>
                  </div>

                  <p className="text-xs text-[var(--mu)] font-mono">
                    Host: <span className="text-[var(--tx)]">{ev.device_id}</span> • Window:{' '}
                    <span>{formatLocalTime(ev.start_ts)}</span> →{' '}
                    <span>{formatLocalTime(ev.end_ts)}</span>
                  </p>

                  {ev.notes && (
                    <p className="text-xs text-[var(--mu)] leading-relaxed max-w-2xl">
                      {noteText(ev.notes)}
                    </p>
                  )}
                </div>

                <div className="flex items-center gap-3 flex-none self-end sm:self-center">
                  {confirmId === ev.id ? (
                    <>
                      <span className="text-xs text-[var(--mu)]">Delete this label?</span>
                      <button
                        onClick={() => handleDelete(ev.id)}
                        disabled={deletingId === ev.id}
                        className="px-3 py-1 rounded-full text-xs bg-[var(--rest)] text-white border-none cursor-pointer"
                      >
                        Yes, delete
                      </button>
                      <button
                        onClick={() => setConfirmId(null)}
                        className="px-3 py-1 rounded-full text-xs border border-[var(--ln)] text-[var(--mu)] bg-transparent cursor-pointer"
                      >
                        Keep
                      </button>
                    </>
                  ) : (
                    <button
                      onClick={() => setConfirmId(ev.id)}
                      className="p-2 rounded-full text-[var(--mu)] hover:text-[var(--rest)] hover:bg-[var(--rest)]/10 transition-colors border-none cursor-pointer"
                      title="Delete label"
                      aria-label="Delete label"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Create / Edit Drawer */}
      <Drawer
        isOpen={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        title="Create label"
        subtitle="A time window you know was an attack or normal activity"
      >
        <form onSubmit={handleCreateSubmit} className="space-y-5 text-sm">
          {errorMsg && (
            <div className="p-3.5 rounded-xl border border-[var(--rest)]/40 bg-[var(--rest)]/10 text-[var(--rest)] text-xs">
              {errorMsg}
            </div>
          )}

          <div>
            <label className="block mb-1.5 text-xs text-[var(--mu)]">Event name</label>
            <input
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              maxLength={80}
              placeholder="e.g. synthetic-beaconing-test"
              className="w-full px-4 py-2.5 rounded-full border border-[var(--ln)] bg-[var(--gl)] text-[var(--tx)] focus:outline-none focus:border-[var(--vio)]"
              required
            />
          </div>

          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className="block mb-1.5 text-xs text-[var(--mu)]">Classification</label>
              <select
                value={label}
                onChange={(e) => setLabel(e.target.value as 'attack' | 'legit')}
                className="w-full px-4 py-2.5 rounded-full border border-[var(--ln)] bg-[var(--gl)] text-[var(--tx)] focus:outline-none focus:border-[var(--vio)] cursor-pointer"
              >
                <option value="attack" className="bg-[var(--bg)]">Attack</option>
                <option value="legit" className="bg-[var(--bg)]">Legitimate</option>
              </select>
            </div>

            <div>
              <label className="block mb-1.5 text-xs text-[var(--mu)]">Source provenance</label>
              <select
                value={source}
                onChange={(e) => setSource(e.target.value as any)}
                className="w-full px-4 py-2.5 rounded-full border border-[var(--ln)] bg-[var(--gl)] text-[var(--tx)] focus:outline-none focus:border-[var(--vio)] cursor-pointer"
              >
                <option value="simulated" className="bg-[var(--bg)]">Simulated</option>
                <option value="manual_activity" className="bg-[var(--bg)]">Manual activity</option>
                <option value="real_incident" className="bg-[var(--bg)]">Real incident</option>
              </select>
            </div>
          </div>

          <div>
            <label className="block mb-1.5 text-xs text-[var(--mu)]">Target host</label>
            <select
              value={targetDevice}
              onChange={(e) => setTargetDevice(e.target.value)}
              className="w-full px-4 py-2.5 rounded-full border border-[var(--ln)] bg-[var(--gl)] text-[var(--tx)] focus:outline-none focus:border-[var(--vio)] cursor-pointer"
            >
              <option value="*" className="bg-[var(--bg)]">All devices (*)</option>
              {devices.map((d) => (
                <option key={d.device_id} value={d.device_id} className="bg-[var(--bg)]">
                  {d.device_id}
                </option>
              ))}
            </select>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block mb-1.5 text-xs text-[var(--mu)]">Start time</label>
              <input
                type="datetime-local"
                value={startTs}
                onChange={(e) => setStartTs(e.target.value)}
                className="w-full px-4 py-2 rounded-2xl border border-[var(--ln)] bg-[var(--gl)] text-[var(--tx)] text-xs font-mono focus:outline-none focus:border-[var(--vio)]"
                required
              />
            </div>
            <div>
              <label className="block mb-1.5 text-xs text-[var(--mu)]">End time</label>
              <input
                type="datetime-local"
                value={endTs}
                onChange={(e) => setEndTs(e.target.value)}
                className="w-full px-4 py-2 rounded-2xl border border-[var(--ln)] bg-[var(--gl)] text-[var(--tx)] text-xs font-mono focus:outline-none focus:border-[var(--vio)]"
                required
              />
            </div>
          </div>

          <div>
            <label className="block mb-1.5 text-xs text-[var(--mu)]">Notes and details</label>
            <textarea
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              rows={3}
              maxLength={MAX_NOTE_CHARS}
              placeholder="What was happening in this window?"
              className="w-full p-4 rounded-2xl border border-[var(--ln)] bg-[var(--gl)] text-[var(--tx)] focus:outline-none focus:border-[var(--vio)] text-xs"
            />
          </div>

          <div className="flex items-center justify-end gap-3 pt-4 border-t border-[var(--ln)]">
            <Button type="button" onClick={() => setDrawerOpen(false)} size="sm">
              Cancel
            </Button>
            <Button type="submit" variant="main" size="sm" disabled={submitting}>
              {submitting ? 'Saving...' : 'Save label'}
            </Button>
          </div>
        </form>
      </Drawer>
    </div>
  );
};
