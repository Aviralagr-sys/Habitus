"""
src/telemetry/collectors.py — Enriched context collectors for Telemetry Platform V5.

Provides interfaces, injected fakes, consent gate, startup self-test,
and per-tick collector heartbeat feeding triage source health.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

CONSENT_NOTICE_TEXT = """
================================================================================
                    TELEMETRY PLATFORM PRIVACY & CONSENT NOTICE
================================================================================
The V5 Telemetry Agent can collect enriched system context to aid in automated
spike triage and anomaly attribution.

WHAT IS COLLECTED:
 - Process metrics: process name, executable class (system, program_files,
   user_profile, temp, downloads), signature verification status, category,
   and resource usage metrics (CPU, RAM, Disk I/O).
 - Connection events: active network socket counts, remote endpoints (IP, port,
   protocol), and owning process name.
 - User context: foreground process name, user idle seconds, and active/idle state.

WHAT IS NEVER COLLECTED:
 - NO command line arguments or command strings.
 - NO full file paths (only coarse directory class).
 - NO file contents or document names.
 - NO window titles, URLs, browser history, or keystrokes.
 - NO packet payloads or network payloads.

Enriched telemetry collection requires explicit user consent and will NOT start
without recorded consent.
================================================================================
"""

PROHIBITED_PROCESS_FIELDS = {
    "cmdline", "command_line", "full_path", "path", "free_text", "arguments", "args"
}

ALLOWED_PROCESS_FIELDS = {
    "pid", "name", "create_time", "cpu_pct", "memory_mb", "read_bytes_rate",
    "write_bytes_rate", "exe_class", "category", "signature_status",
    "parent_name", "ancestor_interactive", "spawn_user_active", "exe_hash"
}

ALLOWED_CONNECTION_FIELDS = {
    "pid", "create_time", "process_name", "remote_ip", "remote_port", "proto", "local_port"
}

ALLOWED_OS_FIELDS = {
    "ts", "provider", "event_id", "event_name", "level"
}


class ConsentGate:
    """
    Enforces user consent before starting any enriched context telemetry collector.
    Prints notice text on first run and refuses collection without consent.
    """

    def __init__(
        self,
        agent_dir: Optional[Path | str] = None,
        accept_flag: bool = False,
        no_flag: bool = False,
    ):
        self.agent_dir = Path(agent_dir) if agent_dir else None
        self.accept_flag = accept_flag
        self.no_flag = no_flag

    def check_consent(self, print_notice: bool = True) -> bool:
        if self.no_flag:
            return False

        if self.agent_dir:
            consent_file = self.agent_dir / "consent.json"
            if consent_file.exists():
                try:
                    data = json.loads(consent_file.read_text(encoding="utf-8"))
                    if data.get("accepted"):
                        return True
                except Exception:
                    pass

        if self.accept_flag:
            if self.agent_dir:
                try:
                    self.agent_dir.mkdir(parents=True, exist_ok=True)
                    record = {
                        "accepted": True,
                        "date": datetime.now(timezone.utc).isoformat(),
                        "version": "0.5.0",
                    }
                    (self.agent_dir / "consent.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
                except Exception:
                    pass
            return True

        if print_notice:
            print(CONSENT_NOTICE_TEXT)
        return False


class ProcessCollector(ABC):
    @abstractmethod
    def collect(self) -> List[Dict[str, Any]]:
        """Collect top-N process samples. Names and categories only."""
        pass

    @abstractmethod
    def self_test(self) -> Dict[str, Any]:
        """Self-test process collection readability."""
        pass


class ConnectionCollector(ABC):
    @abstractmethod
    def collect(self) -> List[Dict[str, Any]]:
        """Collect active socket connections and endpoints."""
        pass

    @abstractmethod
    def self_test(self) -> Dict[str, Any]:
        """Self-test connection attribution readability."""
        pass


class ContextCollector(ABC):
    @abstractmethod
    def collect(self) -> Dict[str, Any]:
        """Collect foreground process and tri-state user idle/active context."""
        pass

    @abstractmethod
    def self_test(self) -> Dict[str, Any]:
        """Self-test foreground window and input idle readability."""
        pass


class OsEventCollector(ABC):
    @abstractmethod
    def collect(self) -> List[Dict[str, Any]]:
        """Collect operating system maintenance and defender events."""
        pass

    @abstractmethod
    def self_test(self) -> Dict[str, Any]:
        """Self-test OS event log source readability (deferred)."""
        pass


class FakeProcessCollector(ProcessCollector):
    def __init__(self, samples: Optional[List[Dict[str, Any]]] = None):
        self.samples = samples or []

    def collect(self) -> List[Dict[str, Any]]:
        return list(self.samples)

    def self_test(self) -> Dict[str, Any]:
        return {"status": "ok", "error": None}


class FakeConnectionCollector(ConnectionCollector):
    def __init__(self, samples: Optional[List[Dict[str, Any]]] = None):
        self.samples = samples or []

    def collect(self) -> List[Dict[str, Any]]:
        return list(self.samples)

    def self_test(self) -> Dict[str, Any]:
        return {"status": "ok", "error": None}


class FakeContextCollector(ContextCollector):
    def __init__(self, sample: Optional[Dict[str, Any]] = None):
        self.sample = sample or {
            "foreground_pid": None,
            "foreground_process": None,
            "user_idle_s": None,
            "is_user_active": None,
        }

    def collect(self) -> Dict[str, Any]:
        return dict(self.sample)

    def self_test(self) -> Dict[str, Any]:
        return {"status": "ok", "error": None}


class FakeOsEventCollector(OsEventCollector):
    """
    Deferred event-log reader. Does not read live event log.
    """
    def __init__(self, samples: Optional[List[Dict[str, Any]]] = None):
        self.samples = samples or []

    def collect(self) -> List[Dict[str, Any]]:
        return list(self.samples)

    def self_test(self) -> Dict[str, Any]:
        return {"status": "ok", "error": None, "deferred": True}


class FailingCollector(ProcessCollector, ConnectionCollector, ContextCollector, OsEventCollector):
    def __init__(self, name: str = "collector", error_msg: str = "Simulated collector failure"):
        self.name = name
        self.error_msg = error_msg

    def collect(self) -> Any:
        raise RuntimeError(self.error_msg)

    def self_test(self) -> Dict[str, Any]:
        raise RuntimeError(self.error_msg)


def sanitize_process_sample(proc: Dict[str, Any]) -> Dict[str, Any]:
    """
    Ensures process samples contain names, categories, and resource metrics only.
    Strictly strips command lines, raw paths, and free text fields.
    """
    sanitized: Dict[str, Any] = {}
    for k, v in proc.items():
        if k in PROHIBITED_PROCESS_FIELDS:
            continue
        if k in ALLOWED_PROCESS_FIELDS:
            sanitized[k] = v
    return sanitized


def sanitize_connection_event(conn: Dict[str, Any]) -> Dict[str, Any]:
    """
    Sanitizes connection events through strict allowlist:
    (pid, create_time, process_name, remote_ip, remote_port, proto, local_port).
    Extra/prohibited fields such as cmdline, url, and window_title are dropped.
    """
    return {k: v for k, v in conn.items() if k in ALLOWED_CONNECTION_FIELDS}


def sanitize_os_event(event: Dict[str, Any]) -> Dict[str, Any]:
    """
    Sanitizes OS maintenance/security events through strict allowlist:
    (ts, provider, event_id, event_name, level).
    Extra/prohibited fields such as cmdline, url, and window_title are dropped.
    """
    return {k: v for k, v in event.items() if k in ALLOWED_OS_FIELDS}


class CollectorManager:
    """
    Coordinates context collectors, enforces consent, executes startup self-tests,
    and produces per-tick collector heartbeats feeding triage source health.
    """

    def __init__(
        self,
        process_collector: Optional[ProcessCollector] = None,
        connection_collector: Optional[ConnectionCollector] = None,
        context_collector: Optional[ContextCollector] = None,
        os_collector: Optional[OsEventCollector] = None,
        consent_gate: Optional[ConsentGate] = None,
    ):
        self.process_collector = process_collector or FakeProcessCollector()
        self.connection_collector = connection_collector or FakeConnectionCollector()
        self.context_collector = context_collector or FakeContextCollector()
        self.os_collector = os_collector or FakeOsEventCollector()
        self.consent_gate = consent_gate or ConsentGate()

        self._collectors = {
            "process": self.process_collector,
            "connection": self.connection_collector,
            "context": self.context_collector,
            "os_events": self.os_collector,
        }

    def run_startup_self_test(self) -> Dict[str, Any]:
        """
        Runs startup self-test across all collectors.
        Records each collector failure as null status plus a counted error.
        """
        self_test_results: Dict[str, Any] = {}
        error_count = 0
        enabled: List[str] = []

        for name, col in self._collectors.items():
            try:
                res = col.self_test()
                status = res.get("status") if isinstance(res, dict) else "ok"
                err = res.get("error") if isinstance(res, dict) else None
                if status == "ok":
                    self_test_results[name] = {"status": "ok", "error": None}
                    enabled.append(name)
                else:
                    self_test_results[name] = {"status": None, "error": err or "Self-test failed"}
                    error_count += 1
            except Exception as exc:
                self_test_results[name] = {"status": None, "error": str(exc)}
                error_count += 1

        return {
            "self_test": self_test_results,
            "collector_errors": error_count,
            "collectors_enabled": enabled,
        }

    def collect_tick(self) -> Dict[str, Any]:
        """
        Executes one collection tick.
        Refuses collection if consent is not granted.
        Produces per-tick collector heartbeat feeding triage source health.
        """
        if not self.consent_gate.check_consent(print_notice=False):
            return {
                "consent_granted": False,
                "heartbeat": None,
                "data": None,
            }

        tick_errors: Dict[str, str] = {}
        proc_samples: List[Dict[str, Any]] = []
        conn_events: List[Dict[str, Any]] = []
        ctx_sample: Optional[Dict[str, Any]] = None
        os_events: List[Dict[str, Any]] = []

        # Process collection
        try:
            raw_procs = self.process_collector.collect()
            proc_samples = [sanitize_process_sample(p) for p in raw_procs]
            proc_ok = True
        except Exception as exc:
            proc_ok = False
            tick_errors["process"] = str(exc)

        # Connection collection
        try:
            raw_conns = self.connection_collector.collect()
            conn_events = [sanitize_connection_event(c) for c in raw_conns]
            conn_ok = True
        except Exception as exc:
            conn_ok = False
            tick_errors["connection"] = str(exc)

        # Context collection
        try:
            raw_ctx = self.context_collector.collect()
            # Foreground app: name only (no window titles)
            ctx_sample = {
                "foreground_pid": raw_ctx.get("foreground_pid"),
                "foreground_process": raw_ctx.get("foreground_process"),
                "user_idle_s": raw_ctx.get("user_idle_s"),
                "is_user_active": raw_ctx.get("is_user_active"),
            }
            ctx_ok = True
        except Exception as exc:
            ctx_ok = False
            tick_errors["context"] = str(exc)

        # OS Event collection (deferred event log reader)
        try:
            raw_os = self.os_collector.collect()
            os_events = [sanitize_os_event(e) for e in raw_os]
            os_ok = True
        except Exception as exc:
            os_ok = False
            tick_errors["os_events"] = str(exc)

        heartbeat = {
            "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "collectors": {
                "process": proc_ok,
                "connection": conn_ok,
                "context": ctx_ok,
                "os_events": os_ok,
            },
            "errors": tick_errors,
        }

        return {
            "consent_granted": True,
            "heartbeat": heartbeat,
            "data": {
                "process_samples": proc_samples,
                "connection_events": conn_events,
                "context": ctx_sample,
                "os_events": os_events,
            },
        }
