"""
src/telemetry/file_watcher.py: the laptop-side half of the ransomware indicators. Counts file activity; never names it.

What it does: watches a short list of folders (Documents, Desktop, Pictures, Downloads, ... by default), and every ~10
seconds summarises what happened as counts: files created / modified / deleted / renamed, how many different folders
were touched, how often each file extension appeared on new or renamed files, and a few flags (names that look like a
ransom note, program files changed, backup locations touched). When a burst is under way it also notes which programs
wrote the most bytes, as a pointer, not proof.

What it never does: report a file name, a folder path or any file content. Names are examined in memory to produce the
counts and then dropped. Nothing is written to disk. It does nothing until the security monitoring consent is given
(the sampler starts it only then and stops it when consent is withdrawn).

Event sources:
  WindowsBackend  ReadDirectoryChangesW, event-driven, one thread per watched folder, recursive. The operating system
                  can drop events when too many arrive at once; that is reported as `overflow`, which is itself a
                  signal, and the watcher keeps going.
  PollingBackend  portable fallback (and what the tests use on any OS): compares folder listings, with a hard cap on
                  how many files it will track. Slower to notice, but needs no special rights.

Configuration (optional): ~/.telemetry-agent/file_watch.json
  {"enabled": true, "roots": ["D:\\\\Work", "C:\\\\Users\\\\me\\\\Documents"], "exclude": ["node_modules", "my-build-cache"]}
  `exclude` adds folder names that are skipped wherever they appear (on top of the built-in list).
"""

from __future__ import annotations

import collections
import json
import logging
import os
from pathlib import Path
import re
import sys
import threading
import time
from typing import Any, Callable, Deque, Dict, Iterable, List, Optional, Set, Tuple

from telemetry import ransomware

logger = logging.getLogger(__name__)

WINDOW_S = 10.0
MAX_DIRS = 5000            # distinct folders remembered per window (counts only past this)
MAX_SEEN_MODIFIED = 20000  # one "modified" per file per window; remembered as hashes
MAX_EXT_KEYS = 64
MAX_UNSENT = 360           # one hour of windows kept in memory while the dashboard is unreachable
ATTRIB_MIN = 60            # changes in a window before the writers are looked at
EXT_RE = re.compile(r"^[a-z0-9_]{1,12}$")
CONFIG_PATH = Path.home() / ".telemetry-agent" / "file_watch.json"


def _ext(name: str) -> str:
    e = os.path.splitext(name)[1][1:].lower()
    return e if EXT_RE.match(e) else ""


class Aggregator:
    """Turns raw (action, relative path) events into window summaries. Thread-safe; memory is bounded."""

    def __init__(self, exclude: Iterable[str] = (), cat: Optional[Dict[str, Any]] = None, clock: Callable[[], float] = time.time):
        self.cat = cat or ransomware.load_catalog()
        self.exclude: Set[str] = {x.lower() for x in list(self.cat.get("default_excluded_dirs", [])) + list(exclude)}
        self.notes = [re.compile(p, re.I) for p in self.cat.get("note_name_patterns", [])]
        self.backup_seg = {x.lower() for x in self.cat.get("backup_segments", [])}
        self.backup_ext = {x.lower() for x in self.cat.get("backup_extensions", [])}
        self.exec_ext = {x.lower() for x in self.cat.get("executable_extensions", [])}
        self.clock = clock
        self._lock = threading.Lock()
        self._reset(self.clock())

    def _reset(self, now: float) -> None:
        self.start = now
        self.c = {"created": 0, "modified": 0, "deleted": 0, "renamed": 0, "double_ext": 0, "note_like": 0,
                  "exec_changed": 0, "backup_touch": 0, "dropped": 0}
        self.dirs: Set[int] = set()
        self.dirs_over = 0
        self.seen_mod: Set[int] = set()
        self.exts: Dict[str, int] = {}
        self.overflowed = False

    @property
    def changes(self) -> int:
        return self.c["created"] + self.c["modified"] + self.c["deleted"] + self.c["renamed"]

    def _skip(self, rel: str) -> bool:
        parts = [p.lower() for p in re.split(r"[\\/]+", rel) if p]
        return any(p in self.exclude for p in parts[1:-1])   # folders below the watched root; the root's own name and the file's name never exclude

    def add(self, action: str, rel: str, old: Optional[str] = None) -> None:
        if not rel or self._skip(rel):
            return
        name = re.split(r"[\\/]", rel)[-1]
        with self._lock:
            if action == "modified":
                if "." not in name:
                    return                     # almost always a folder whose contents changed, not a file
                h = hash(rel)
                if h in self.seen_mod:
                    return                     # Windows reports one save as several writes
                if len(self.seen_mod) < MAX_SEEN_MODIFIED:
                    self.seen_mod.add(h)
            self.c[action] += 1
            d = hash(os.path.dirname(rel))
            if d not in self.dirs:
                if len(self.dirs) < MAX_DIRS:
                    self.dirs.add(d)
                else:
                    self.dirs_over += 1
            e = _ext(name)
            if action in ("created", "renamed") and e and (e in self.exts or len(self.exts) < MAX_EXT_KEYS):
                self.exts[e] = self.exts.get(e, 0) + 1
            if action == "created" and any(p.search(name) for p in self.notes):
                self.c["note_like"] += 1
            if e in self.exec_ext and action != "deleted":
                self.c["exec_changed"] += 1
            segs = {p.lower() for p in re.split(r"[\\/]+", rel) if p}
            if action != "created" and (e in self.backup_ext or segs & self.backup_seg):
                self.c["backup_touch"] += 1
            if action == "renamed" and old:
                old_name = re.split(r"[\\/]", old)[-1]
                if name.lower().startswith(old_name.lower() + ".") and len(name) > len(old_name) + 1:
                    self.c["double_ext"] += 1   # report.docx -> report.docx.locked

    def overflow(self, dropped: int = 0) -> None:
        with self._lock:
            self.overflowed = True
            self.c["dropped"] += max(0, dropped)

    def flush(self, now: float, force: bool = False) -> Optional[Dict[str, Any]]:
        """Close the window if it is due. None for a quiet window (nothing is sent for silence)."""
        with self._lock:
            if not force and now - self.start < WINDOW_S:
                return None
            secs = max(1.0, now - self.start)
            quiet = self.changes == 0 and not self.overflowed
            out = None
            if not quiet:
                top = sorted(self.exts.items(), key=lambda kv: -kv[1])[:8]
                out = {"start": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.start)), "secs": round(min(secs, 60.0), 1),
                       **{k: min(v, 1_000_000) for k, v in self.c.items()}, "dirs": len(self.dirs) + self.dirs_over,
                       "exts": [{"ext": k, "n": v} for k, v in top], "overflow": self.overflowed}
            self._reset(now)
            return out


# ----------------------------------------------------------------------- event sources

class PollingBackend:
    """Compares folder listings. Portable, bounded (max_files), and it recognises renames by inode where the OS has one."""

    def __init__(self, roots: Iterable[str], exclude: Iterable[str] = (), max_files: int = 100_000):
        self.roots = [str(r) for r in roots]
        self.exclude = {x.lower() for x in exclude}
        self.max_files = max_files
        self.state: Optional[Dict[str, Tuple[int, int, int]]] = None
        self.truncated = False

    def _scan(self) -> Dict[str, Tuple[int, int, int]]:
        out: Dict[str, Tuple[int, int, int]] = {}
        self.truncated = False
        for root in self.roots:
            for dp, dn, fn in os.walk(root):
                dn[:] = [d for d in dn if d.lower() not in self.exclude]
                for f in fn:
                    if len(out) >= self.max_files:
                        self.truncated = True
                        return out
                    p = os.path.join(dp, f)
                    try:
                        st = os.stat(p)
                    except OSError:
                        continue
                    out[os.path.join(os.path.basename(root), os.path.relpath(p, root))] = (st.st_mtime_ns, st.st_size, st.st_ino)
        return out

    def poll(self) -> List[Tuple[str, str, Optional[str]]]:
        cur = self._scan()
        if self.state is None:
            self.state = cur
            return []
        prev, self.state = self.state, cur
        gone = {k: v for k, v in prev.items() if k not in cur}
        new = {k: v for k, v in cur.items() if k not in prev}
        events: List[Tuple[str, str, Optional[str]]] = []
        by_inode = {v[2]: k for k, v in gone.items() if v[2]}
        for k, v in list(new.items()):
            old = by_inode.get(v[2]) if v[2] else None
            if old is not None and old in gone and gone[old][1] == v[1]:
                events.append(("renamed", k, old))
                del new[k]
                del gone[old]
        events += [("created", k, None) for k in new] + [("deleted", k, None) for k in gone]
        events += [("modified", k, None) for k, v in cur.items() if k in prev and (prev[k][0], prev[k][1]) != (v[0], v[1])]
        return events


class WindowsBackend:
    """ReadDirectoryChangesW on each folder, recursive, on its own thread. Only constructed on Windows."""

    FILTER = 0x1 | 0x2 | 0x8 | 0x10        # FILE_NAME | DIR_NAME | SIZE | LAST_WRITE
    BUF = 1 << 18

    def __init__(self, roots: Iterable[str], agg: Aggregator):
        self.roots = [str(r) for r in roots]
        self.agg = agg
        self._stop = threading.Event()
        self._handles: List[Any] = []
        self._threads: List[threading.Thread] = []
        import ctypes
        from ctypes import wintypes as wt
        self.ct, self.wt = ctypes, wt
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        self.k32 = k
        k.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, wt.LPVOID, wt.DWORD, wt.DWORD, wt.HANDLE]
        k.CreateFileW.restype = ctypes.c_void_p
        k.ReadDirectoryChangesW.argtypes = [ctypes.c_void_p, wt.LPVOID, wt.DWORD, wt.BOOL, wt.DWORD, ctypes.POINTER(wt.DWORD), wt.LPVOID, wt.LPVOID]
        k.ReadDirectoryChangesW.restype = wt.BOOL
        k.CancelIoEx.argtypes = [ctypes.c_void_p, wt.LPVOID]
        k.CancelIoEx.restype = wt.BOOL
        k.CloseHandle.argtypes = [ctypes.c_void_p]
        self.invalid = ctypes.c_void_p(-1).value

    def start(self) -> None:
        for root in self.roots:
            t = threading.Thread(target=self._loop, args=(root,), name="file-watch", daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self) -> None:
        self._stop.set()
        for h in list(self._handles):
            self.k32.CancelIoEx(h, None)          # wakes the blocked ReadDirectoryChangesW with ERROR_OPERATION_ABORTED
        for t in self._threads:
            t.join(timeout=2.0)

    def _loop(self, root: str) -> None:
        ct, wt, k = self.ct, self.wt, self.k32
        h = k.CreateFileW(root, 0x0001, 0x1 | 0x2 | 0x4, None, 3, 0x02000000, None)   # LIST_DIRECTORY, share all, OPEN_EXISTING, BACKUP_SEMANTICS
        if h is None or h == self.invalid:
            logger.warning("cannot watch a folder (error %s); skipping it", ct.get_last_error())
            return
        self._handles.append(h)
        buf = ct.create_string_buffer(self.BUF)
        ret = wt.DWORD(0)
        base = os.path.basename(os.path.normpath(root))
        try:
            while not self._stop.is_set():
                if not k.ReadDirectoryChangesW(h, buf, self.BUF, True, self.FILTER, ct.byref(ret), None, None):
                    break
                n = ret.value
                if n == 0:
                    self.agg.overflow(0)           # the OS buffer overflowed: events were lost
                    continue
                self._dispatch(ct.string_at(buf, n), base)
        finally:
            try:
                self._handles.remove(h)
            except ValueError:
                pass
            k.CloseHandle(h)

    def _dispatch(self, data: bytes, base: str) -> None:
        import struct
        off, old = 0, None
        while off + 12 <= len(data):
            nxt, action, ln = struct.unpack_from("<III", data, off)
            name = data[off + 12: off + 12 + ln].decode("utf-16-le", errors="replace")
            rel = os.path.join(base, name)
            if action == 1:
                self.agg.add("created", rel)
            elif action == 2:
                self.agg.add("deleted", rel)
            elif action == 3:
                self.agg.add("modified", rel)
            elif action == 4:
                old = rel
            elif action == 5:
                self.agg.add("renamed", rel, old)
                old = None
            if nxt == 0:
                break
            off += nxt


# ----------------------------------------------------------------------- the watcher

def default_roots(home: Optional[Path] = None, cat: Optional[Dict[str, Any]] = None) -> List[str]:
    home = home or Path.home()
    cat = cat or ransomware.load_catalog()
    return [str(home / d) for d in cat.get("default_roots", []) if (home / d).is_dir()]


def load_config(path: Optional[Path] = None, home: Optional[Path] = None) -> Dict[str, Any]:
    cfg: Dict[str, Any] = {"enabled": True, "roots": [], "exclude": []}
    p = path or CONFIG_PATH
    try:
        raw = json.loads(Path(p).read_text(encoding="utf-8-sig"))
        if isinstance(raw, dict):
            cfg["enabled"] = bool(raw.get("enabled", True))
            cfg["roots"] = [str(x) for x in raw.get("roots", []) if isinstance(x, str)][:20]
            cfg["exclude"] = [str(x) for x in raw.get("exclude", []) if isinstance(x, str)][:100]
    except (OSError, ValueError):
        pass
    cfg["roots"] = [r for r in (cfg["roots"] or default_roots(home)) if os.path.isdir(r)]
    return cfg


class FileWatcher:
    def __init__(self, roots: Iterable[str], exclude: Iterable[str] = (), backend: Optional[Any] = None,
                 clock: Callable[[], float] = time.time, io_reader: Optional[Callable[[], Dict[int, Tuple[str, str, int]]]] = None,
                 classify: Optional[Callable[[str], Tuple[str, str]]] = None, cat: Optional[Dict[str, Any]] = None):
        self.roots = list(roots)
        self.clock = clock
        self.agg = Aggregator(exclude, cat, clock)
        self.backend = backend
        self.polling = isinstance(backend, PollingBackend)
        self.io_reader = io_reader or _psutil_io
        self.classify = classify
        self.pending: Deque[Dict[str, Any]] = collections.deque(maxlen=MAX_UNSENT)
        self.windows_dropped = 0
        self._io_start: Optional[Dict[int, Tuple[str, str, int]]] = None
        self.running = False

    def start(self) -> bool:
        if self.running or not self.roots:
            return self.running
        if self.backend is None:
            if sys.platform == "win32":
                try:
                    self.backend = WindowsBackend(self.roots, self.agg)
                except Exception:
                    logger.exception("event-driven file watching unavailable; falling back to polling")
            if self.backend is None:
                self.backend = PollingBackend(self.roots, self.agg.exclude)
                self.polling = True
        if self.polling:
            self.backend.poll()               # prime: the first listing is the baseline, not activity
        else:
            self.backend.start()
        self.running = True
        return True

    def stop(self) -> None:
        if self.running and self.backend is not None and hasattr(self.backend, "stop"):
            self.backend.stop()
        self.running = False
        self.pending.clear()
        self._io_start = None
        self.agg.flush(self.clock(), force=True)

    def tick(self) -> None:
        """Call every few seconds. Feeds polled events in, and closes the window when it is due."""
        if not self.running:
            return
        now = self.clock()
        if self.polling:
            for action, rel, old in self.backend.poll():
                self.agg.add(action, rel, old)
        if self._io_start is None and self.agg.changes >= ATTRIB_MIN:
            self._safe_io_start()
        w = self.agg.flush(now)
        if w is None:
            return
        if self._io_start is not None:
            w["writers"] = self._writers()
            self._io_start = None
        if len(self.pending) == self.pending.maxlen:
            self.windows_dropped += 1
        self.pending.append(w)

    def _safe_io_start(self) -> None:
        try:
            self._io_start = self.io_reader()
        except Exception:
            self._io_start = None

    def _writers(self) -> List[Dict[str, Any]]:
        try:
            end = self.io_reader()
        except Exception:
            return []
        start = self._io_start or {}
        by_name: Dict[str, Dict[str, Any]] = {}
        for pid, (name, exe, wb) in end.items():
            delta = wb - (start[pid][2] if pid in start else 0)
            if delta < 1_000_000:
                continue
            cur = by_name.setdefault(name, {"proc": name, "mb": 0.0, "exe": exe})
            cur["mb"] += delta / 1e6
        out = []
        for w in sorted(by_name.values(), key=lambda x: -x["mb"])[:3]:
            loc, sig = ("unknown", "unknown")
            if self.classify and w["exe"]:
                try:
                    loc, sig = self.classify(w["exe"])
                except Exception:
                    pass
            out.append({"proc": w["proc"], "mb": round(w["mb"], 1), "loc": loc, "sig": sig})
        return out

    def peek(self, limit: int = 12) -> List[Dict[str, Any]]:
        """The oldest unsent windows. They stay queued until ack() says the dashboard has them."""
        return list(self.pending)[:limit]

    def ack(self, n: int) -> None:
        for _ in range(min(n, len(self.pending))):
            self.pending.popleft()

    def health(self) -> Dict[str, Any]:
        return {"running": self.running, "mode": "polling" if self.polling else "events", "roots": len(self.roots),
                "unsent_windows": len(self.pending), "dropped_windows": self.windows_dropped,
                "truncated": bool(getattr(self.backend, "truncated", False))}


def _psutil_io() -> Dict[int, Tuple[str, str, int]]:
    import psutil
    out: Dict[int, Tuple[str, str, int]] = {}
    for p in psutil.process_iter(["pid", "name"]):
        try:
            io = p.io_counters()
            exe = ""
            try:
                exe = p.exe()
            except Exception:
                pass
            out[p.info["pid"]] = (re.sub(r"[^\w .()+\-]", "_", p.info.get("name") or "")[:64] or "unnamed", exe, io.write_bytes)
        except Exception:
            continue
    return out


def main(argv: Optional[List[str]] = None) -> int:
    """Preview: watch for N seconds and print the window summaries that WOULD be sent (nothing is sent)."""
    import argparse
    ap = argparse.ArgumentParser(description="Print file-activity summaries (counts only) for a few seconds. Sends nothing.")
    ap.add_argument("--seconds", type=int, default=30)
    ap.add_argument("--root", action="append", default=[])
    a = ap.parse_args(argv)
    cfg = load_config()
    roots = a.root or cfg["roots"]
    w = FileWatcher(roots, cfg["exclude"])
    print(f"watching {len(roots)} folder(s) for {a.seconds}s (counts only, no names)")
    w.start()
    t_end = time.time() + a.seconds
    while time.time() < t_end:
        time.sleep(2)
        w.tick()
    w.agg.flush(time.time(), force=True)
    w.tick()
    print(json.dumps(w.peek(100), indent=2))
    w.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
