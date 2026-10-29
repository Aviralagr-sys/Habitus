"""
src/telemetry/collectors_live.py — Live process and connection telemetry collectors.

Implements lazy psutil imports, strict validation matrices, top-N capping,
self-exclusion, and safe exception handling.
"""

from __future__ import annotations

import concurrent.futures
import math
import os
import queue
import subprocess
import sys
import threading
import time
from contextlib import nullcontext
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from telemetry.collectors import (
    ProcessCollector,
    ConnectionCollector,
    ContextCollector,
    OsEventCollector,
    sanitize_process_sample,
    sanitize_connection_event,
)


INTERACTIVE_ANCESTORS: Set[str] = {
    "explorer.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "windowsterminal.exe",
    "wt.exe",
    "code.exe",
    "conhost.exe",
}
"""Named set of known interactive shells, terminals, and desktop managers."""

NON_INTERACTIVE_ROOTS: Set[str] = {
    "services.exe",
    "wininit.exe",
    "svchost.exe",
}
"""Named set of system root processes whose spawned children are non-interactive."""


_raw_proc_info_by_pid: Dict[int, Any] = {}


def parse_subject_for_microsoft(subject: Optional[str]) -> bool:
    """
    Match Microsoft exactly: require O=Microsoft Corporation (case-insensitive, exact attribute).
    Rejects subjects where Microsoft only appears in CN, OU, or partial match.
    """
    if not subject:
        return False
    import re
    parts = [p.strip() for p in re.split(r"[,;]", subject)]
    for p in parts:
        if p.lower() == "o=microsoft corporation":
            return True
    return False


AUTHENTICODE_SCRIPT: str = (
    "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
    "$p = $env:TELEMETRY_SIG_PATH; "
    "if (-not $p) { 'unknown'; exit 0 }; "
    "$sig = Get-AuthenticodeSignature -LiteralPath $p; "
    "if ($sig.Status -eq 'Valid') { "
    "  Write-Output 'Valid'; "
    "  if ($sig.SignerCertificate) { Write-Output $sig.SignerCertificate.Subject } "
    "} elseif ($sig.Status -eq 'NotSigned') { "
    "  Write-Output 'unsigned' "
    "} else { "
    "  Write-Output 'invalid' "
    "}"
)


class SignatureResolver:
    """
    C2 / E1: Resolves Windows Authenticode signature status asynchronously off the tick path.
    Cached per (path, size, mtime).
    Path is passed exclusively via TELEMETRY_SIG_PATH environment variable to child PowerShell process.
    Vocabulary: 'signed', 'microsoft', 'unsigned', 'invalid', 'unknown'.
    Paths never leave the machine.
    """

    def __init__(
        self,
        runner: Optional[Callable[..., Any]] = None,
        max_workers: int = 2,
        timeout: float = 3.0,
        clock: Optional[Callable[[], float]] = None,
    ):
        self.runner = runner or self._default_runner
        self.timeout = timeout
        self.clock = clock or time.time
        self._cache: Dict[Tuple[str, int, float], str] = {}
        self._retry_state: Dict[Tuple[str, int, float], Dict[str, Any]] = {}
        self._pending: Set[Tuple[str, int, float]] = set()
        self._lock = threading.Lock()
        self._queue: queue.Queue = queue.Queue()
        self._workers: List[threading.Thread] = []
        for i in range(max_workers):
            t = threading.Thread(
                target=self._worker_loop,
                daemon=True,
                name=f"SignatureResolverWorker-{i}",
            )
            t.start()
            self._workers.append(t)

    def _worker_loop(self) -> None:
        while True:
            try:
                item = self._queue.get()
                if item is None:
                    break
                self._resolve(item)
            except Exception:
                pass
            finally:
                try:
                    self._queue.task_done()
                except Exception:
                    pass

    @staticmethod
    def _default_runner(cmd: List[str], timeout: float = 3.0, env: Optional[Dict[str, str]] = None) -> Any:
        creationflags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            shell=False,
            env=env,
            creationflags=creationflags,
        )
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
            return subprocess.CompletedProcess(cmd, proc.returncode, stdout=stdout, stderr=stderr)
        except subprocess.TimeoutExpired:
            if sys.platform == "win32":
                try:
                    subprocess.run(
                        ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        shell=False,
                        timeout=5.0,
                    )
                except Exception:
                    pass
            else:
                try:
                    proc.kill()
                except Exception:
                    pass
            try:
                stdout, stderr = proc.communicate(timeout=2.0)
            except Exception:
                stdout, stderr = "", ""
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=timeout, output=stdout, stderr=stderr)

    def get_file_stat(self, file_path: str) -> Optional[Tuple[str, int, float]]:
        try:
            st = os.stat(file_path)
            return (file_path, st.st_size, st.st_mtime)
        except (OSError, ValueError):
            return None

    def get_signature_status(self, file_path: str) -> str:
        """
        Returns signature status: 'signed', 'microsoft', 'unsigned', 'invalid', or 'unknown'.
        Returns 'unknown' immediately if not yet resolved, on non-Windows without custom runner, or on error.
        Never blocks the tick.
        """
        if not file_path:
            return "unknown"

        if sys.platform != "win32" and self.runner == self._default_runner:
            return "unknown"

        stat_info = self.get_file_stat(file_path)
        if stat_info is None:
            return "unknown"

        now = self.clock()
        with self._lock:
            if stat_info in self._cache:
                return self._cache[stat_info]
            if stat_info in self._retry_state:
                retry_info = self._retry_state[stat_info]
                if retry_info.get("attempts", 0) >= 3:
                    return "unknown"
                if now < retry_info.get("next_retry", 0.0):
                    return "unknown"
            if stat_info not in self._pending:
                self._pending.add(stat_info)
                self._queue.put(stat_info)

        return "unknown"

    def shutdown(self, wait: bool = True) -> None:
        if not wait:
            return
        for _ in range(len(self._workers)):
            self._queue.put(None)
        for t in self._workers:
            t.join(timeout=1.0)

    def _resolve(self, stat_info: Tuple[str, int, float]) -> None:
        file_path, size, mtime = stat_info
        status = "unknown"
        success = False
        try:
            cmd = [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                AUTHENTICODE_SCRIPT,
            ]
            child_env = dict(os.environ)
            child_env["TELEMETRY_SIG_PATH"] = file_path
            try:
                res = self.runner(cmd, timeout=self.timeout, env=child_env)
            except TypeError:
                res = self.runner(cmd, timeout=self.timeout)

            if hasattr(res, "stdout"):
                out = (res.stdout or "").strip()
            else:
                out = str(res).strip()

            lines = [line.strip() for line in out.splitlines() if line.strip()]
            if not lines:
                status = "unknown"
            else:
                first_line = lines[0].lower()
                subject = lines[1] if len(lines) > 1 else ""
                if first_line == "valid":
                    if parse_subject_for_microsoft(subject):
                        status = "microsoft"
                    else:
                        status = "signed"
                elif first_line == "microsoft":
                    status = "microsoft"
                elif first_line == "signed":
                    status = "signed"
                elif first_line == "unsigned":
                    status = "unsigned"
                elif first_line == "invalid":
                    status = "invalid"
                else:
                    status = "unknown"

            if status in ("signed", "microsoft", "unsigned", "invalid"):
                success = True
        except Exception:
            status = "unknown"
        finally:
            now = self.clock()
            with self._lock:
                if success:
                    self._cache[stat_info] = status
                    self._retry_state.pop(stat_info, None)
                else:
                    prev_attempts = self._retry_state.get(stat_info, {}).get("attempts", 0)
                    attempts = prev_attempts + 1
                    if attempts == 1:
                        self._retry_state[stat_info] = {"attempts": 1, "next_retry": now + 60.0}
                    elif attempts == 2:
                        self._retry_state[stat_info] = {"attempts": 2, "next_retry": now + 300.0}
                    else:
                        self._retry_state[stat_info] = {"attempts": attempts, "next_retry": float("inf")}
                        self._cache[stat_info] = "unknown"
                self._pending.discard(stat_info)


SLOW_CPU_READ_S: float = 0.003
SLOW_PID_EVERY_N_TICKS: int = 4


class LiveProcessCollector(ProcessCollector):
    """
    Live process collector using psutil lazily inside methods.
    Enforces validation, top-N=40 capping, self-exclusion, and process sanitization.
    """

    def __init__(
        self,
        own_pid: Optional[int] = None,
        own_create_time: Optional[float] = None,
        sig_resolver: Optional[SignatureResolver] = None,
        hasher: Optional[Any] = None,
        context_source: Optional[Any] = None,
        tick_interval_s: float = 15.0,
        slow_cpu_read_s: float = SLOW_CPU_READ_S,
        slow_pid_every_n_ticks: int = SLOW_PID_EVERY_N_TICKS,
        perf_counter: Optional[Callable[[], float]] = None,
    ):
        self.own_pid = own_pid if own_pid is not None else os.getpid()
        self.own_create_time = own_create_time
        self.validation_errors = 0
        self.drop_reasons: Dict[str, int] = {}
        self._io_state: Dict[Tuple[int, float], Tuple[float, float, float]] = {}
        self.sig_resolver = sig_resolver or SignatureResolver()
        self._catalog: Optional[Dict[str, Any]] = None
        self._known_os: Optional[Dict[str, Any]] = None
        self.context_source = context_source
        self.tick_interval_s = float(tick_interval_s)
        self.slow_cpu_read_s = float(slow_cpu_read_s)
        self.slow_pid_every_n_ticks = int(slow_pid_every_n_ticks)
        self._custom_perf = perf_counter is not None
        self.perf_counter = perf_counter or time.perf_counter
        self._slow_procs: Dict[Tuple[int, Optional[float]], Dict[str, Any]] = {}
        self._next_slow_phase: int = (-1) % self.slow_pid_every_n_ticks
        self._collect_pass_count: int = 0
        self._spawn_user_active: Dict[Tuple[int, float], int] = {}
        self.last_pass_slow_refreshed: int = 0
        self.last_pass_stats: Dict[str, Any] = {
            "exe_path_missing": 0,
            "hash_failed": 0,
            "sig_unknown_no_exe": 0,
            "sig_unknown_with_exe": 0,
            "defender_exe_path_missing": False,
        }
        if hasher is not None:
            self.hasher = hasher
        else:
            try:
                from telemetry.triage import LazyExeHasher
                self.hasher = LazyExeHasher()
            except Exception:
                self.hasher = None

    @property
    def slow_pids_count(self) -> int:
        return len(self._slow_procs)

    def _lookup_category(self, name: str) -> Optional[str]:
        if not name:
            return None
        name_lower = name.lower()
        try:
            from telemetry.catalog import load_catalog, get_known_os_processes
            if self._known_os is None:
                self._known_os = get_known_os_processes()
            if name_lower in self._known_os:
                return "os_maintenance"
            if self._catalog is None:
                self._catalog = load_catalog()
            for cat_name, cat_obj in self._catalog.get("categories", {}).items():
                for p in cat_obj.get("processes", []):
                    if p.get("name", "").lower() == name_lower:
                        return cat_name
        except Exception:
            pass
        return None

    def _get_parent_name(self, proc: Any, pid_map: Optional[Dict[int, Any]] = None, max_depth: int = 8) -> Optional[str]:
        if pid_map is not None:
            pid = proc if isinstance(proc, int) else getattr(proc, "pid", None)
            if pid is None and hasattr(proc, "_pid"):
                pid = getattr(proc, "_pid")
            if pid is None and hasattr(proc, "info") and isinstance(proc.info, dict):
                pid = proc.info.get("pid")
            if pid is not None:
                parent_info = pid_map.get(pid)
                if parent_info:
                    ppid = parent_info[0]
                    c_ctime = parent_info[2] if len(parent_info) > 2 else None
                    if ppid and ppid > 0 and ppid != pid:
                        parent_entry = pid_map.get(ppid)
                        if parent_entry:
                            p_ctime = parent_entry[2] if len(parent_entry) > 2 else None
                            if p_ctime is not None and c_ctime is not None and p_ctime > c_ctime:
                                return None
                            return parent_entry[1]
                    elif ppid is None and hasattr(proc, "parent"):
                        try:
                            parent = proc.parent()
                            if parent and hasattr(parent, "name"):
                                return parent.name()
                        except Exception:
                            pass
            return None

        curr = proc
        for _ in range(max_depth):
            try:
                parent = curr.parent() if hasattr(curr, "parent") else None
                if not parent:
                    return None
                p_name = parent.name() if hasattr(parent, "name") else None
                if p_name:
                    return p_name
                curr = parent
            except Exception:
                return None
        return None

    def _get_ancestor_interactive(self, proc: Any, pid_map: Optional[Dict[int, Any]] = None, max_depth: int = 8) -> Optional[bool]:
        """
        D6/I2: Walks up to 8 ancestor levels nearest-first.
        Returns True if nearest matched ancestor is in INTERACTIVE_ANCESTORS.
        Returns False if nearest matched ancestor is in NON_INTERACTIVE_ROOTS.
        Returns None if neither set is encountered within 8 levels.
        """
        if pid_map is not None:
            curr_pid = proc if isinstance(proc, int) else getattr(proc, "pid", None)
            if curr_pid is None and hasattr(proc, "_pid"):
                curr_pid = getattr(proc, "_pid")
            if curr_pid is None and hasattr(proc, "info") and isinstance(proc.info, dict):
                curr_pid = proc.info.get("pid")

            parent_info = pid_map.get(curr_pid) if curr_pid is not None else None
            curr_ctime = parent_info[2] if parent_info and len(parent_info) > 2 else None
            if curr_ctime is None:
                curr_ctime = getattr(proc, "create_time", None) if not isinstance(proc, int) else None
                if callable(curr_ctime):
                    try:
                        curr_ctime = curr_ctime()
                    except Exception:
                        curr_ctime = None
                if curr_ctime is None and hasattr(proc, "info") and isinstance(proc.info, dict):
                    curr_ctime = proc.info.get("create_time")

            parent_info = pid_map.get(curr_pid) if curr_pid is not None else None
            if (parent_info is None or parent_info[0] is None) and hasattr(proc, "parent"):
                curr = proc
                for _ in range(max_depth):
                    try:
                        parent = curr.parent() if hasattr(curr, "parent") else None
                        if not parent:
                            break
                        p_name = parent.name() if hasattr(parent, "name") else None
                        if p_name:
                            p_lower = p_name.lower()
                            if p_lower in INTERACTIVE_ANCESTORS:
                                return True
                            if p_lower in NON_INTERACTIVE_ROOTS:
                                return False
                        curr = parent
                    except Exception:
                        break
                return None

            visited = set()
            for _ in range(max_depth):
                if curr_pid is None or curr_pid in visited:
                    break
                visited.add(curr_pid)
                p_info = pid_map.get(curr_pid)
                if not p_info:
                    break
                ppid = p_info[0]
                if ppid is None or ppid == curr_pid or ppid <= 0:
                    break
                parent_entry = pid_map.get(ppid)
                if not parent_entry:
                    break
                p_name = parent_entry[1]
                p_ctime = parent_entry[2] if len(parent_entry) > 2 else None

                # PID reuse check: if parent create_time is after child create_time, it is PID reuse
                if p_ctime is not None and curr_ctime is not None and p_ctime > curr_ctime:
                    break

                if p_name:
                    p_lower = p_name.lower()
                    if p_lower in INTERACTIVE_ANCESTORS:
                        return True
                    if p_lower in NON_INTERACTIVE_ROOTS:
                        return False

                curr_pid = ppid
                curr_ctime = p_ctime
            return None

        curr = proc
        for _ in range(max_depth):
            try:
                parent = curr.parent() if hasattr(curr, "parent") else None
                if not parent:
                    break
                p_name = parent.name() if hasattr(parent, "name") else None
                if p_name:
                    p_lower = p_name.lower()
                    if p_lower in INTERACTIVE_ANCESTORS:
                        return True
                    if p_lower in NON_INTERACTIVE_ROOTS:
                        return False
                curr = parent
            except Exception:
                break
        return None

    def is_self_process(self, pid: Any, create_time: Any) -> bool:
        if pid != self.own_pid:
            return False
        if self.own_create_time is not None and create_time is not None:
            try:
                return abs(float(create_time) - float(self.own_create_time)) < 1.0
            except (ValueError, TypeError):
                return True
        return True

    def _record_drop(self, reason: str) -> None:
        self.drop_reasons[reason] = self.drop_reasons.get(reason, 0) + 1

    def validate_sample(self, raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Validate process sample:
          - pid: int > 0 (type int, not bool, > 0)
          - create_time: finite float/int > 0
          - name: str 1..64 chars with no path separators (/ or \\)
          - cpu_pct: finite float/int 0..6400
          - memory_mb: finite float/int 0..1_000_000
          - io rates: finite float/int >= 0
          - NaN/inf/negative/str-for-number rejected.
        Drops sample and increments validation_errors on any violation.
        """
        try:
            pid = raw.get("pid")
            if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
                self.validation_errors += 1
                self._record_drop("rejected:pid")
                return None

            ctime = raw.get("create_time")
            if isinstance(ctime, bool) or not isinstance(ctime, (int, float)):
                self.validation_errors += 1
                self._record_drop("rejected:create_time")
                return None
            ctime = float(ctime)
            if not math.isfinite(ctime) or ctime <= 0.0:
                self.validation_errors += 1
                self._record_drop("rejected:create_time")
                return None

            name = raw.get("name")
            if not isinstance(name, str):
                self.validation_errors += 1
                self._record_drop("rejected:name")
                return None
            if len(name) < 1 or len(name) > 64 or "/" in name or "\\" in name:
                self.validation_errors += 1
                self._record_drop("rejected:name")
                return None

            cpu_pct = raw.get("cpu_pct")
            if isinstance(cpu_pct, bool) or not isinstance(cpu_pct, (int, float)):
                self.validation_errors += 1
                self._record_drop("rejected:cpu_pct")
                return None
            cpu_pct = float(cpu_pct)
            if not math.isfinite(cpu_pct) or cpu_pct < 0.0 or cpu_pct > 6400.0:
                self.validation_errors += 1
                self._record_drop("rejected:cpu_pct")
                return None

            mem_mb = raw.get("memory_mb")
            if isinstance(mem_mb, bool) or not isinstance(mem_mb, (int, float)):
                self.validation_errors += 1
                self._record_drop("rejected:memory_mb")
                return None
            mem_mb = float(mem_mb)
            if not math.isfinite(mem_mb) or mem_mb < 0.0 or mem_mb > 1_000_000.0:
                self.validation_errors += 1
                self._record_drop("rejected:memory_mb")
                return None

            r_rate = raw.get("read_bytes_rate", 0.0)
            if r_rate is not None:
                if isinstance(r_rate, bool) or not isinstance(r_rate, (int, float)):
                    self.validation_errors += 1
                    self._record_drop("rejected:read_bytes_rate")
                    return None
                r_rate = float(r_rate)
                if not math.isfinite(r_rate) or r_rate < 0.0:
                    self.validation_errors += 1
                    self._record_drop("rejected:read_bytes_rate")
                    return None

            w_rate = raw.get("write_bytes_rate", 0.0)
            if w_rate is not None:
                if isinstance(w_rate, bool) or not isinstance(w_rate, (int, float)):
                    self.validation_errors += 1
                    self._record_drop("rejected:write_bytes_rate")
                    return None
                w_rate = float(w_rate)
                if not math.isfinite(w_rate) or w_rate < 0.0:
                    self.validation_errors += 1
                    self._record_drop("rejected:write_bytes_rate")
                    return None

            # Construct clean sample and pass through sanitize_process_sample
            clean = dict(raw)
            clean["pid"] = pid
            clean["create_time"] = ctime
            clean["name"] = name
            clean["cpu_pct"] = cpu_pct
            clean["memory_mb"] = mem_mb
            clean["read_bytes_rate"] = r_rate
            clean["write_bytes_rate"] = w_rate
            return sanitize_process_sample(clean)

        except Exception:
            self.validation_errors += 1
            self._record_drop("validate_sample_rejected")
            return None

    def cap_and_rank(self, samples: List[Dict[str, Any]], limit: int = 40) -> List[Dict[str, Any]]:
        """
        Cap top N=40 processes per tick (ranked by cpu_pct descending, then memory_mb descending).
        """
        sorted_samples = sorted(
            samples,
            key=lambda s: (float(s.get("cpu_pct") or 0.0), float(s.get("memory_mb") or 0.0)),
            reverse=True,
        )
        return sorted_samples[:limit]

    def collect(self) -> List[Dict[str, Any]]:
        """
        Collect process samples via lazy psutil import.
        Never fails the tick on AccessDenied, NoSuchProcess, or ZombieProcess.
        """
        import psutil
        from telemetry.catalog import classify_exe_path

        if sys.platform.startswith("win"):
            try:
                import psutil._pswindows as _psw
                from psutil._common import memoize_when_activated as _memoize_when_activated

                if not hasattr(_psw, "_raw_proc_info_by_pid"):
                    _psw._raw_proc_info_by_pid = {}

                _orig_psw_proc_info = getattr(_psw.Process, "_proc_info", None)
                if _orig_psw_proc_info is not None and getattr(_orig_psw_proc_info, "__name__", "") != "_query_process_info":
                    @_memoize_when_activated
                    def _query_process_info(self):
                        ret = _psw.cext.proc_info(self.pid)
                        assert len(ret) == len(_psw.pinfo_map)
                        _psw._raw_proc_info_by_pid[self.pid] = ret
                        return ret

                    _psw.Process._proc_info = _query_process_info
            except Exception:
                pass

        if self.own_create_time is None:
            try:
                self.own_create_time = psutil.Process(self.own_pid).create_time()
            except Exception:
                pass

        collected: List[Dict[str, Any]] = []
        attrs = ["pid", "name", "create_time", "memory_info", "io_counters", "exe"]

        import time
        now_mono = time.monotonic()
        now_t = self.perf_counter() if self._custom_perf else now_mono
        self._collect_pass_count += 1
        seen_procs = set()

        raw_candidates = []
        pid_map: Dict[int, Tuple[Optional[int], str, Optional[float]]] = {}

        bulk_ppid_map: Optional[Dict[int, int]] = None
        try:
            if hasattr(psutil, "_ppid_map") and callable(psutil._ppid_map):
                bulk_ppid_map = psutil._ppid_map()
            elif hasattr(getattr(psutil, "_psplatform", None), "ppid_map"):
                bulk_ppid_map = psutil._psplatform.ppid_map()
        except AttributeError:
            bulk_ppid_map = None
        except Exception:
            bulk_ppid_map = None

        slow_by_pid = {}
        for k, v in self._slow_procs.items():
            pid_k, ctime_k = k
            slow_by_pid[pid_k] = (k, v)

        slow_refreshed_count = 0

        try:
            for proc in psutil.process_iter(attrs=None, ad_value=None):
                try:
                    proc_pid = getattr(proc, "pid", None)
                    if proc_pid in slow_by_pid:
                        k, slow_info = slow_by_pid[proc_pid]
                        info = dict(slow_info.get("info") or {})
                        pid = proc_pid
                        ctime = slow_info.get("ctime")
                        name = slow_info.get("name") or info.get("name") or ""
                        ppid = bulk_ppid_map.get(pid) if bulk_ppid_map is not None else slow_info.get("ppid")
                        if pid is not None:
                            pid_map[pid] = (ppid, name, float(ctime) if ctime is not None else None)
                        raw_candidates.append((proc, info, pid, ctime, name))
                        continue

                    oneshot_ctx = (
                        proc.oneshot()
                        if (hasattr(proc, "oneshot") and callable(proc.oneshot))
                        else nullcontext()
                    )
                    with oneshot_ctx:
                        info = getattr(proc, "info", None)
                        if info is None and hasattr(proc, "as_dict"):
                            info = proc.as_dict(attrs=attrs)
                        if not info:
                            self._record_drop("info_empty")
                            continue

                        pid = info.get("pid")
                        ctime = info.get("create_time")
                        if ctime is None and hasattr(proc, "create_time"):
                            try:
                                ctime = proc.create_time() if callable(proc.create_time) else proc.create_time
                            except Exception:
                                ctime = None

                        if bulk_ppid_map is not None:
                            ppid = bulk_ppid_map.get(pid)
                        else:
                            ppid = info.get("ppid") if info else None
                            if ppid is None and hasattr(proc, "ppid"):
                                try:
                                    ppid = proc.ppid() if callable(proc.ppid) else proc.ppid
                                except Exception:
                                    ppid = None
                            elif ppid is None and hasattr(proc, "parent"):
                                try:
                                    parent = proc.parent()
                                    ppid = getattr(parent, "pid", None)
                                except Exception:
                                    ppid = None

                        name = info.get("name") or ""
                        if not name and hasattr(proc, "name"):
                            try:
                                name = proc.name() if callable(proc.name) else proc.name
                            except Exception:
                                name = ""

                        if pid is not None:
                            pid_map[pid] = (ppid, name, float(ctime) if ctime is not None else None)

                        raw_candidates.append((proc, info, pid, ctime, name))
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess) as exc:
                    self._record_drop(f"exception:{type(exc).__name__}")
                    continue
                except Exception as exc:
                    self.validation_errors += 1
                    self._record_drop(f"exception:{type(exc).__name__}")
                    continue

            valid_candidates: List[Dict[str, Any]] = []
            proc_meta: Dict[Tuple[int, Any], Tuple[Any, Dict[str, Any]]] = {}

            for proc, info, pid, ctime, name in raw_candidates:
                try:
                    if self.is_self_process(pid, ctime):
                        continue

                    proc_key = (pid, ctime)
                    seen_procs.add(proc_key)

                    # K2/L2: Time CPU read and stagger slow PID refresh using per-pid phase
                    is_slow = proc_key in self._slow_procs
                    should_read = True
                    if is_slow:
                        slow_info = self._slow_procs[proc_key]
                        phase = slow_info.get("phase", 0)
                        if (self._collect_pass_count + phase) % self.slow_pid_every_n_ticks != 0:
                            should_read = False
                            cpu_pct = slow_info["last_cpu_pct"]

                    if should_read:
                        if is_slow:
                            slow_refreshed_count += 1
                        t0 = self.perf_counter()
                        try:
                            if hasattr(proc, "cpu_percent") and callable(proc.cpu_percent):
                                raw_cpu = proc.cpu_percent()
                            elif info and "cpu_percent" in info:
                                raw_cpu = info.get("cpu_percent")
                            else:
                                raw_cpu = 0.0
                        except Exception:
                            raw_cpu = 0.0
                        t_dur = self.perf_counter() - t0
                        cpu_pct = float(raw_cpu or 0.0)

                        if is_slow:
                            raw_pinfo_map = getattr(sys.modules.get("psutil._pswindows"), "_raw_proc_info_by_pid", _raw_proc_info_by_pid)
                            raw_pinfo = raw_pinfo_map.get(pid)
                            if raw_pinfo is not None:
                                from types import SimpleNamespace
                                info["io_counters"] = SimpleNamespace(
                                    read_bytes=raw_pinfo[8],
                                    write_bytes=raw_pinfo[9],
                                )
                                info["memory_info"] = SimpleNamespace(
                                    rss=raw_pinfo[14],
                                )
                            elif hasattr(proc, "as_dict") and callable(proc.as_dict):
                                try:
                                    fresh = proc.as_dict(attrs=["io_counters", "memory_info"])
                                    if fresh:
                                        if "io_counters" in fresh:
                                            info["io_counters"] = fresh["io_counters"]
                                        if "memory_info" in fresh:
                                            info["memory_info"] = fresh["memory_info"]
                                except Exception:
                                    pass
                            elif hasattr(proc, "io_counters") and callable(proc.io_counters):
                                try:
                                    info["io_counters"] = proc.io_counters()
                                except Exception:
                                    pass

                        if t_dur > self.slow_cpu_read_s:
                            if proc_key in self._slow_procs:
                                phase = self._slow_procs[proc_key].get("phase", 0)
                            else:
                                phase = self._next_slow_phase % self.slow_pid_every_n_ticks
                                self._next_slow_phase += 1

                            self._slow_procs[proc_key] = {
                                "last_cpu_pct": cpu_pct,
                                "last_read_tick": self._collect_pass_count,
                                "phase": phase,
                                "ctime": ctime,
                                "name": name,
                                "ppid": ppid,
                                "info": dict(info) if isinstance(info, dict) else {},
                                "last_r_rate": self._slow_procs[proc_key].get("last_r_rate", 0.0) if proc_key in self._slow_procs else 0.0,
                                "last_w_rate": self._slow_procs[proc_key].get("last_w_rate", 0.0) if proc_key in self._slow_procs else 0.0,
                            }
                        elif is_slow:
                            del self._slow_procs[proc_key]

                    mem_info = info.get("memory_info")
                    rss_bytes = (
                        mem_info.rss
                        if (mem_info and hasattr(mem_info, "rss"))
                        else (mem_info.get("rss", 0) if isinstance(mem_info, dict) else 0)
                    )
                    memory_mb = round(rss_bytes / (1024.0 * 1024.0), 3)

                    io_info = info.get("io_counters")
                    r_bytes_cum = (
                        getattr(io_info, "read_bytes", 0)
                        if io_info and hasattr(io_info, "read_bytes")
                        else (io_info.get("read_bytes", 0) if isinstance(io_info, dict) else 0)
                    )
                    w_bytes_cum = (
                        getattr(io_info, "write_bytes", 0)
                        if io_info and hasattr(io_info, "write_bytes")
                        else (io_info.get("write_bytes", 0) if isinstance(io_info, dict) else 0)
                    )

                    proc_key = (pid, ctime)
                    seen_procs.add(proc_key)

                    if is_slow and not should_read:
                        slow_info = self._slow_procs[proc_key]
                        r_rate = slow_info.get("last_r_rate", 0.0)
                        w_rate = slow_info.get("last_w_rate", 0.0)
                    else:
                        if proc_key in self._io_state:
                            prev_r, prev_w, prev_t = self._io_state[proc_key]
                            dt = now_t - prev_t
                            if dt > 0:
                                delta_r = float(r_bytes_cum) - prev_r
                                delta_w = float(w_bytes_cum) - prev_w
                                r_rate = max(0.0, delta_r / dt) if delta_r >= 0 else 0.0
                                w_rate = max(0.0, delta_w / dt) if delta_w >= 0 else 0.0
                            else:
                                r_rate = 0.0
                                w_rate = 0.0
                        else:
                            r_rate = 0.0
                            w_rate = 0.0
                        self._io_state[proc_key] = (float(r_bytes_cum), float(w_bytes_cum), now_t)
                        if proc_key in self._slow_procs:
                            self._slow_procs[proc_key]["last_r_rate"] = r_rate
                            self._slow_procs[proc_key]["last_w_rate"] = w_rate

                    base_sample = {
                        "pid": pid,
                        "create_time": ctime,
                        "name": name,
                        "cpu_pct": cpu_pct,
                        "memory_mb": memory_mb,
                        "read_bytes_rate": float(r_rate),
                        "write_bytes_rate": float(w_rate),
                    }
                    validated = self.validate_sample(base_sample)
                    if validated is not None:
                        valid_candidates.append(validated)
                        proc_meta[proc_key] = (proc, info)

                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess) as exc:
                    self._record_drop(f"exception:{type(exc).__name__}")
                    continue
                except Exception as exc:
                    self.validation_errors += 1
                    self._record_drop(f"exception:{type(exc).__name__}")
                    continue

            # Rank and cut to top 40 FIRST before enrichment
            top_candidates = self.cap_and_rank(valid_candidates, limit=40)

            exe_path_missing_cnt = 0
            hash_failed_cnt = 0
            sig_unknown_no_exe_cnt = 0
            sig_unknown_with_exe_cnt = 0
            defender_seen = False
            defender_missing = False

            # Enrich ONLY the top 40 processes
            for sample in top_candidates:
                proc_key = (sample["pid"], sample["create_time"])
                proc, info = proc_meta[proc_key]
                name = sample["name"]
                ctime = sample["create_time"]

                exe_path = info.get("exe") or ""
                has_exe = bool(exe_path)
                exe_class = classify_exe_path(exe_path)
                category = self._lookup_category(name)
                parent_name = self._get_parent_name(proc, pid_map=pid_map)
                ancestor_interactive = self._get_ancestor_interactive(proc, pid_map=pid_map)

                # spawn_user_active: evaluated on first sight of (pid, ctime) in this instance
                if proc_key in self._spawn_user_active:
                    spawn_user_active = self._spawn_user_active[proc_key]
                else:
                    spawn_user_active = 0
                    if self._collect_pass_count > 1:
                        now_wall = time.time()
                        proc_age = now_wall - float(ctime)
                        if 0.0 <= proc_age <= 2.0 * self.tick_interval_s:
                            if self.context_source is not None:
                                ctx_s = getattr(self.context_source, "last_sample", None)
                                if isinstance(ctx_s, dict) and ctx_s.get("is_user_active") == 1:
                                    ctx_mono = getattr(self.context_source, "last_collected_mono", None)
                                    if ctx_mono is not None:
                                        sample_age = now_mono - ctx_mono
                                        if 0.0 <= sample_age <= 2.0 * self.tick_interval_s:
                                            spawn_user_active = 1
                    self._spawn_user_active[proc_key] = spawn_user_active

                sig_status = self.sig_resolver.get_signature_status(exe_path) if exe_path else "unknown"
                exe_hash = None
                if self.hasher and exe_path:
                    try:
                        exe_hash = self.hasher.get_hash_async(exe_path)
                    except Exception:
                        exe_hash = None

                # K3: Tally gap counters over kept samples (<= 40)
                if not has_exe:
                    exe_path_missing_cnt += 1
                else:
                    if self.hasher is not None and not exe_hash:
                        hash_failed_cnt += 1

                if sig_status == "unknown":
                    if not has_exe:
                        sig_unknown_no_exe_cnt += 1
                    else:
                        sig_unknown_with_exe_cnt += 1

                if category == "os_maintenance" and name.lower() in ("msmpeng.exe", "mpcmdrun.exe"):
                    defender_seen = True
                    if not has_exe:
                        defender_missing = True

                sample["exe_class"] = exe_class
                sample["category"] = category
                sample["parent_name"] = parent_name
                sample["ancestor_interactive"] = ancestor_interactive
                sample["spawn_user_active"] = spawn_user_active
                sample["signature_status"] = sig_status
                sample["exe_hash"] = exe_hash
                collected.append(sample)

            self.last_pass_stats = {
                "exe_path_missing": int(exe_path_missing_cnt),
                "hash_failed": int(hash_failed_cnt),
                "sig_unknown_no_exe": int(sig_unknown_no_exe_cnt),
                "sig_unknown_with_exe": int(sig_unknown_with_exe_cnt),
                "defender_exe_path_missing": bool(defender_seen and defender_missing),
            }
            self.last_pass_slow_refreshed = slow_refreshed_count

            # Prune processes no longer seen
            expired = [k for k in self._io_state if k not in seen_procs]
            for k in expired:
                del self._io_state[k]

            expired_spawn = [k for k in self._spawn_user_active if k not in seen_procs]
            for k in expired_spawn:
                del self._spawn_user_active[k]

            expired_slow = [k for k in self._slow_procs if k not in seen_procs]
            for k in expired_slow:
                del self._slow_procs[k]

        except Exception:
            self.validation_errors += 1

        return self.cap_and_rank(collected, limit=40)

    def self_test(self) -> Dict[str, Any]:
        """Self-test process collection readability."""
        try:
            import psutil
            p = psutil.Process(self.own_pid)
            _ = p.name()
            return {"status": "ok", "error": None}
        except Exception as exc:
            return {"status": None, "error": str(exc)}


class LiveConnectionCollector(ConnectionCollector):
    """
    Live connection collector using psutil lazily inside methods.
    Enforces ipaddress parsing, loopback/unspecified drops, port/proto validation,
    per-process capping via filter_connection_events_cap, and sanitization.
    """

    def __init__(self):
        self.validation_errors = 0
        self.collector_errors = 0

    def validate_connection(self, raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Validate connection event:
          - remote_ip: parsed via ipaddress; loopback and unspecified dropped.
          - remote_port: int 0..65535.
          - local_port: int 0..65535 (if present).
          - proto: in {'tcp', 'udp'}.
          - pid: int > 0 (if present).
          - create_time: finite float > 0 (if present).
        Returns sanitized connection dict, or None on validation failure.
        """
        import ipaddress

        try:
            raw_ip = raw.get("remote_ip")
            if not isinstance(raw_ip, str):
                self.validation_errors += 1
                return None
            try:
                ip_obj = ipaddress.ip_address(raw_ip)
            except ValueError:
                self.validation_errors += 1
                return None

            if ip_obj.is_loopback or ip_obj.is_unspecified:
                self.validation_errors += 1
                return None

            remote_port = raw.get("remote_port")
            if isinstance(remote_port, bool) or not isinstance(remote_port, int):
                self.validation_errors += 1
                return None
            if remote_port < 0 or remote_port > 65535:
                self.validation_errors += 1
                return None

            local_port = raw.get("local_port")
            if local_port is not None:
                if isinstance(local_port, bool) or not isinstance(local_port, int):
                    self.validation_errors += 1
                    return None
                if local_port < 0 or local_port > 65535:
                    self.validation_errors += 1
                    return None

            proto = raw.get("proto")
            if not isinstance(proto, str) or proto.lower() not in {"tcp", "udp"}:
                self.validation_errors += 1
                return None

            pid = raw.get("pid")
            if pid is not None:
                if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
                    self.validation_errors += 1
                    return None

            ctime = raw.get("create_time")
            if ctime is not None:
                if isinstance(ctime, bool) or not isinstance(ctime, (int, float)):
                    self.validation_errors += 1
                    return None
                ctime = float(ctime)
                if not math.isfinite(ctime) or ctime <= 0.0:
                    self.validation_errors += 1
                    return None

            clean = dict(raw)
            clean["remote_ip"] = str(ip_obj)
            clean["remote_port"] = remote_port
            if local_port is not None:
                clean["local_port"] = local_port
            clean["proto"] = proto.lower()
            if pid is not None:
                clean["pid"] = pid
            if ctime is not None:
                clean["create_time"] = ctime

            return sanitize_connection_event(clean)
        except Exception:
            self.validation_errors += 1
            return None

    def cap_connections_per_process(
        self, conns: List[Dict[str, Any]], cap_per_proc: int = 50
    ) -> List[Dict[str, Any]]:
        """
        Reuses existing per-process per-tick cap helper (filter_connection_events_cap).
        """
        from telemetry.triage import filter_connection_events_cap

        by_proc: Dict[Any, List[Dict[str, Any]]] = {}
        for c in conns:
            proc_key = (c.get("pid"), c.get("process_name"))
            by_proc.setdefault(proc_key, []).append(c)

        capped: List[Dict[str, Any]] = []
        for _, proc_conns in by_proc.items():
            filtered, _ = filter_connection_events_cap(proc_conns, cap=cap_per_proc)
            capped.extend(filtered)
        return capped

    def collect(self) -> List[Dict[str, Any]]:
        """
        Collect active connection events using lazy psutil.
        AccessDenied is recorded as a collector failure, not an unhandled exception.
        """
        import socket
        try:
            import psutil
        except ImportError:
            self.collector_errors += 1
            return []

        try:
            net_conns = psutil.net_connections(kind="inet")
        except psutil.AccessDenied:
            self.collector_errors += 1
            return []
        except Exception:
            self.collector_errors += 1
            return []

        raw_events: List[Dict[str, Any]] = []
        proc_cache: Dict[int, tuple] = {}

        for conn in net_conns:
            try:
                if not conn.raddr:
                    continue

                r_ip = conn.raddr[0] if isinstance(conn.raddr, tuple) else getattr(conn.raddr, "ip", None)
                r_port = conn.raddr[1] if isinstance(conn.raddr, tuple) else getattr(conn.raddr, "port", None)

                l_port = None
                if conn.laddr:
                    l_port = conn.laddr[1] if isinstance(conn.laddr, tuple) else getattr(conn.laddr, "port", None)

                proto = "tcp" if getattr(conn, "type", None) == socket.SOCK_STREAM else "udp"

                pid = getattr(conn, "pid", None)
                proc_name = ""
                create_time = 0.0

                if pid and pid > 0:
                    if pid in proc_cache:
                        proc_name, create_time = proc_cache[pid]
                    else:
                        try:
                            p = psutil.Process(pid)
                            proc_name = p.name()
                            create_time = p.create_time()
                            proc_cache[pid] = (proc_name, create_time)
                        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                            proc_name = ""
                            create_time = 0.0
                            proc_cache[pid] = (proc_name, create_time)

                item = {
                    "pid": pid,
                    "create_time": create_time,
                    "process_name": proc_name,
                    "remote_ip": r_ip,
                    "remote_port": r_port,
                    "local_port": l_port,
                    "proto": proto,
                }
                validated = self.validate_connection(item)
                if validated is not None:
                    raw_events.append(validated)
            except Exception:
                self.collector_errors += 1
                continue

        return self.cap_connections_per_process(raw_events)

    def self_test(self) -> Dict[str, Any]:
        """Self-test connection attribution readability."""
        if self.collector_errors > 0:
            return {"status": None, "error": f"Collector recorded {self.collector_errors} error(s)"}
        try:
            import psutil
            _ = psutil.net_connections(kind="inet")
            return {"status": "ok", "error": None}
        except Exception as exc:
            return {"status": None, "error": str(exc)}


class NullOsEventCollector(OsEventCollector):
    """
    C3: Null OS event collector for live mode.
    Always returns empty event list and reports unavailable so heartbeat os_events stays false.
    """

    def __init__(self):
        self.unavailable_count = 0

    def collect(self) -> List[Dict[str, Any]]:
        return []

    def self_test(self) -> Dict[str, Any]:
        return {"status": None, "error": "os_events unavailable on this platform"}


class LiveContextCollector(ContextCollector):
    """
    C3: Live context collector.
    Foreground process NAME and user idle seconds only.
    Windows: ctypes user32 (GetForegroundWindow, GetWindowThreadProcessId, GetLastInputInfo) + psutil.
    NO window title, NO cmdline.
    Non-Windows: context unavailable (counted), never faked.
    """

    def __init__(self, user32: Any = None, kernel32: Any = None):
        self.user32 = user32
        self.kernel32 = kernel32
        self.unavailable_count = 0
        self.last_sample: Optional[Dict[str, Any]] = None
        self.last_collected_mono: Optional[float] = None

    def _resolve_win32(self) -> Tuple[Any, Any]:
        u32 = self.user32
        k32 = self.kernel32
        if u32 is None or k32 is None:
            try:
                import ctypes
                windll = getattr(ctypes, "windll", None)
                if windll is not None:
                    if u32 is None:
                        u32 = getattr(windll, "user32", None)
                    if k32 is None:
                        k32 = getattr(windll, "kernel32", None)
            except Exception:
                pass
        return u32, k32

    def collect(self) -> Dict[str, Any]:
        import sys
        if sys.platform != "win32" and self.user32 is None:
            self.unavailable_count += 1
            res = {
                "foreground_pid": None,
                "foreground_process": None,
                "user_idle_s": None,
                "is_user_active": None,
            }
            self.last_sample = res
            self.last_collected_mono = time.monotonic()
            return res

        user32, kernel32 = self._resolve_win32()
        if not user32:
            self.unavailable_count += 1
            res = {
                "foreground_pid": None,
                "foreground_process": None,
                "user_idle_s": None,
                "is_user_active": None,
            }
            self.last_sample = res
            self.last_collected_mono = time.monotonic()
            return res

        try:
            import ctypes
            from ctypes import wintypes

            # 1. Structure definition
            class LASTINPUTINFO(ctypes.Structure):
                _fields_ = [
                    ("cbSize", wintypes.UINT),
                    ("dwTime", wintypes.DWORD),
                ]

            # Set argtypes and restype on ctypes calls
            if hasattr(user32, "GetForegroundWindow"):
                try:
                    user32.GetForegroundWindow.argtypes = []
                    user32.GetForegroundWindow.restype = wintypes.HWND
                except Exception:
                    pass
            if hasattr(user32, "GetWindowThreadProcessId"):
                try:
                    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
                    user32.GetWindowThreadProcessId.restype = wintypes.DWORD
                except Exception:
                    pass
            if hasattr(user32, "GetLastInputInfo"):
                try:
                    user32.GetLastInputInfo.argtypes = [ctypes.POINTER(LASTINPUTINFO)]
                    user32.GetLastInputInfo.restype = wintypes.BOOL
                except Exception:
                    pass

            if kernel32 and hasattr(kernel32, "GetTickCount64"):
                try:
                    kernel32.GetTickCount64.argtypes = []
                    kernel32.GetTickCount64.restype = ctypes.c_ulonglong
                except Exception:
                    pass
            if kernel32 and hasattr(kernel32, "GetTickCount"):
                try:
                    kernel32.GetTickCount.argtypes = []
                    kernel32.GetTickCount.restype = wintypes.DWORD
                except Exception:
                    pass

            # Foreground window -> PID -> Process Name via psutil
            hwnd = user32.GetForegroundWindow()
            foreground_pid = None
            foreground_process = None

            if hwnd:
                pid = wintypes.DWORD()
                user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
                foreground_pid = pid.value
                if foreground_pid:
                    try:
                        import psutil
                        proc = psutil.Process(foreground_pid)
                        foreground_process = proc.name()
                    except Exception:
                        foreground_process = None

            # 2. User Idle Seconds via GetLastInputInfo
            lii = LASTINPUTINFO()
            lii.cbSize = ctypes.sizeof(LASTINPUTINFO)
            user_idle_s = None

            if user32.GetLastInputInfo(ctypes.byref(lii)):
                tick_count = None
                if kernel32:
                    if hasattr(kernel32, "GetTickCount64"):
                        try:
                            val = kernel32.GetTickCount64()
                            if isinstance(val, (int, float)):
                                tick_count = val
                        except Exception:
                            pass
                    if tick_count is None and hasattr(kernel32, "GetTickCount"):
                        try:
                            val = kernel32.GetTickCount()
                            if isinstance(val, (int, float)):
                                tick_count = val
                        except Exception:
                            pass
                if tick_count is None:
                    tick_count = getattr(user32, "GetTickCount", lambda: lii.dwTime)()

                diff_ms = (int(tick_count) - int(lii.dwTime)) & 0xFFFFFFFF
                if diff_ms > 0x7FFFFFFF:
                    user_idle_s = None
                else:
                    user_idle_s = round(diff_ms / 1000.0, 3)

            res = {
                "foreground_pid": foreground_pid,
                "foreground_process": foreground_process,
                "user_idle_s": user_idle_s,
                "is_user_active": (1 if user_idle_s <= 30.0 else 0) if user_idle_s is not None else None,
            }
            self.last_sample = res
            self.last_collected_mono = time.monotonic()
            return res
        except Exception:
            self.unavailable_count += 1
            res = {
                "foreground_pid": None,
                "foreground_process": None,
                "user_idle_s": None,
                "is_user_active": None,
            }
            self.last_sample = res
            self.last_collected_mono = time.monotonic()
            return res

    def self_test(self) -> Dict[str, Any]:
        import sys
        if sys.platform != "win32" and self.user32 is None:
            return {"status": None, "error": "Context collection unavailable on non-Windows"}
        user32, _ = self._resolve_win32()
        if not user32:
            return {"status": None, "error": "user32 unavailable"}
        return {"status": "ok", "error": None}

