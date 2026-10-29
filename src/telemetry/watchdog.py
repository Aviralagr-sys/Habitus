"""
telemetry/watchdog.py — keeps the long-running parts alive without any console window.

Helpers kept from the PowerShell era (restart-command builders, PID lock) plus the windowless Python
supervisor at the bottom: `watchdog` supervises, `run <job>` runs one job. See tools/chronos_service.pyw.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Optional


def build_server_restart_cmd(server_script: str, bind_host: str = "127.0.0.1") -> str:
    """
    Builds the PowerShell command line to launch run_server.ps1 detached,
    propagating the configured bind host.
    """
    clean_path = str(Path(server_script).resolve())
    return (
        f'powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass '
        f'-File "{clean_path}" -BindHost "{bind_host}"'
    )


def build_agent_restart_cmd(agent_script: str) -> str:
    """
    Builds the PowerShell command line to launch run_agent.ps1 detached.
    """
    clean_path = str(Path(agent_script).resolve())
    return (
        f'powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass '
        f'-File "{clean_path}"'
    )


def check_watchdog_lock(lock_path: Path, my_pid: Optional[int] = None) -> bool:
    """
    Ensures a single watchdog instance is active using a PID-verified lock file.
    Returns True if this process acquired/owns the lock, False if another active
    watchdog process is currently running.
    """
    if my_pid is None:
        my_pid = os.getpid()

    lock_path = Path(lock_path)
    if lock_path.exists():
        try:
            content = lock_path.read_text(encoding="utf-8").strip()
            if content:
                existing_pid = int(content)
                if existing_pid == my_pid:
                    return True
                import psutil
                if psutil.pid_exists(existing_pid):
                    return False  # Another active watchdog process owns the lock
        except (ValueError, OSError):
            pass

    # Acquire or update lock
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        lock_path.write_text(str(my_pid), encoding="utf-8")
        return True
    except OSError:
        return False


# --------------------------------------------------------------------------------------------------
# Windowless supervisor. Run it with pythonw.exe (no console at all): `tools/chronos_service.pyw watchdog`
# starts the five long-running parts, each as `pythonw -m telemetry.watchdog run <job>`.
# Why: a console program started "hidden" still gets a Windows Terminal window when Windows Terminal is
# the default terminal, and closing that window kills the program, so the old PowerShell watchdog
# restarted everything every minute and opened another batch of windows each time.
# --------------------------------------------------------------------------------------------------
import json
import runpy
import socket
import subprocess
import sys
import time
import traceback
from datetime import datetime, timezone

JOBS = ("server", "agent", "monitor", "activity_sampler", "security_sampler")
NO_WINDOW = 0x08000000  # CREATE_NO_WINDOW
LOCK_BUSY = 75  # exit code when another copy already holds the lock
QUICK_EXIT_S = 120  # a process that dies sooner than this counts as a failed start
TICK_S = 30.0
EXIT_HINTS = {
    0: "it exited normally",
    1: "it crashed, see the traceback in its own log",
    LOCK_BUSY: "another copy already holds its lock",
    0xC000013A: "its console was closed (or Ctrl+C)",
}
DEFAULT_CONFIG = {
    "device_id": None,  # None: this computer's name
    "bind_host": None,  # None: $TELEMETRY_BIND_HOST or 127.0.0.1
    "port": 8765,
    "interval": 15,
    "flush_every": 4,
    "keep_awake": False,  # opt-in: stops the laptop sleeping, so it is off unless you switch it on
}


def project_root() -> Path:
    return Path(__file__).resolve().parents[2]


def utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log_line(f, who: str, msg: str) -> None:
    f.write(f"[{utc_stamp()}] [{who}] {msg}\n")


def load_config(data_dir: Path) -> dict:
    """server_data/services.json over the defaults; a missing or broken file just means the defaults."""
    cfg = dict(DEFAULT_CONFIG)
    try:
        cfg.update(json.loads((Path(data_dir) / "services.json").read_text(encoding="utf-8-sig")))
    except (OSError, ValueError):
        pass
    cfg["device_id"] = cfg["device_id"] or socket.gethostname().lower()
    cfg["bind_host"] = cfg["bind_host"] or os.environ.get("TELEMETRY_BIND_HOST") or "127.0.0.1"
    return cfg


def job_args(job: str, cfg: dict, data_dir: Path) -> list:
    """Arguments for `python -m telemetry.<job>`."""
    data_dir = Path(data_dir)
    if job == "server":
        return ["--host", cfg["bind_host"], "--port", str(cfg["port"]), "--data-dir", str(data_dir)]
    if job == "monitor":
        return []
    # this laptop's own device key (it can only send its own data); the admin key only if that is missing
    key = data_dir / "device_key.txt"
    if not key.exists():
        key = data_dir / "api_key.txt"
    args = ["--server", f"http://localhost:{cfg['port']}", "--key-file", str(key), "--device-id", cfg["device_id"]]
    if job == "agent":
        args += ["--interval", str(cfg["interval"]), "--flush-every", str(cfg["flush_every"])]
        if cfg["keep_awake"]:
            args.append("--keep-awake")
    elif job == "activity_sampler":
        args += ["--interval", str(cfg["interval"])]
    return args


def job_of(cmdline) -> Optional[str]:
    """Which job a process command line is, whether started by this supervisor or by the old `-m telemetry.<job>`."""
    c = list(cmdline or [])
    for i, a in enumerate(c):
        if a == "telemetry.watchdog" and c[i + 1 : i + 2] == ["run"] and c[i + 2 : i + 3] and c[i + 2] in JOBS:
            return c[i + 2]
        if i and c[i - 1] == "-m" and a.startswith("telemetry.") and a[len("telemetry.") :] in JOBS:
            return a[len("telemetry.") :]
    return None


def hold_lock(path: Path):
    """Exclusive OS lock held for the life of the process (freed by the OS if it dies, so never stale).
    Returns the open file, or None when another process holds it."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    f = open(path, "a+b")
    try:
        if os.name == "nt":
            import msvcrt

            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        return None
    return f


def open_log(path: Path):
    """Append-mode UTF-8 log. The old PowerShell logs are UTF-16 and a log over 10 MB is large: both are moved aside."""
    path = Path(path)
    try:
        if path.exists():
            with open(path, "rb") as r:
                head = r.read(2)
            if head in (b"\xff\xfe", b"\xfe\xff") or path.stat().st_size > 10_000_000:
                os.replace(path, path.with_name(path.name + ".old"))
    except OSError:
        pass
    return open(path, "a", encoding="utf-8", errors="replace", buffering=1)


def add_no_window(kwargs: dict) -> dict:
    kwargs["creationflags"] = kwargs.get("creationflags", 0) | NO_WINDOW
    return kwargs


def make_popen_quiet() -> None:
    """Under pythonw every child console program (powershell, netsh, nvidia-smi) would open its own window."""
    if os.name != "nt":
        return
    orig = subprocess.Popen.__init__

    def init(self, *a, **kw):
        orig(self, *a, **add_no_window(kw))

    subprocess.Popen.__init__ = init


def pythonw() -> str:
    if os.name == "nt":
        w = Path(sys.executable).with_name("pythonw.exe")
        if w.exists():
            return str(w)
    return sys.executable


def spawn(job: str, root: Path):
    kw: dict = {}
    if os.name == "nt":
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 0  # SW_HIDE
        kw = {"creationflags": NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP, "startupinfo": si}
    env = dict(os.environ, PYTHONPATH=str(Path(root) / "src"))
    return subprocess.Popen(
        [pythonw(), "-m", "telemetry.watchdog", "run", job],
        cwd=str(root), env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        close_fds=True, **kw,
    )


def backoff_s(fails: int) -> float:
    """Wait before the next restart: none for the first failure, then 15 s doubling up to 15 minutes."""
    return 0.0 if fails <= 1 else min(900.0, 15.0 * 2 ** (fails - 2))


def last_line(path: Path) -> str:
    try:
        with open(path, "rb") as r:
            r.seek(0, os.SEEK_END)
            r.seek(max(0, r.tell() - 4000))
            lines = [x.strip() for x in r.read().decode("utf-8", "replace").splitlines() if x.strip()]
        return lines[-1][:200] if lines else ""
    except OSError:
        return ""


ALERT_AFTER = 3


def tick(state: dict, running: set, now: float, start, say, tail=lambda job: "", alert=None) -> None:
    """One supervision pass. `running` is the set of jobs seen alive; `start(job)` returns a Popen-like handle;
    `say(msg)` logs. Every restart is logged with its reason. `alert(title, body)`, when given, fires once when a job has
    failed ALERT_AFTER times in a row, so a crash loop reaches the person instead of only the log."""
    for job in JOBS:
        s = state.setdefault(job, {"proc": None, "t0": 0.0, "fails": 0, "wait_until": 0.0})
        if job in running:
            if s["fails"] and now - s["t0"] >= QUICK_EXIT_S:
                s["fails"] = 0
            continue
        if s["proc"] is not None and s["proc"].poll() is None:
            continue  # still alive, just not matched by the scan
        if s["proc"] is not None:  # we started it and it is gone: say why
            rc = s["proc"].poll()
            up = now - s["t0"]
            s["fails"] = s["fails"] + 1 if up < QUICK_EXIT_S else 1
            s["wait_until"] = now + backoff_s(s["fails"])
            hint = EXIT_HINTS.get(rc, "")
            say(f"{job}: exited with code {rc} after {up:.0f}s" + (f" ({hint})" if hint else "")
                + (f"; last log line: {tail(job)}" if tail(job) else "")
                + (f"; waiting {backoff_s(s['fails']):.0f}s before restarting" if backoff_s(s["fails"]) else ""))
            s["proc"] = None
            if alert and s["fails"] == ALERT_AFTER:
                alert(f"Habitus: {job} keeps stopping", f"It exited {ALERT_AFTER} times in a row (code {rc}). See server_data/{job}.log.")
        if now < s["wait_until"]:
            continue
        reason = "restarting after it stopped" if s["t0"] else "no running process found"
        s["proc"] = start(job)
        s["t0"] = now
        say(f"{job}: {reason}; started pid {getattr(s['proc'], 'pid', '?')}")


def run_job(job: str, root: Optional[Path] = None) -> int:
    """`pythonw -m telemetry.watchdog run <job>`: one lock per job, output to server_data/<job>.log, then the module."""
    root = Path(root) if root else project_root()
    data = root / "server_data"
    lock = hold_lock(data / "locks" / f"{job}.lock")
    log = open_log(data / f"{job}.log")
    if lock is None:
        log_line(log, job, "already running (another copy holds the lock); this copy exits")
        return LOCK_BUSY
    sys.stdout = sys.stderr = log  # pythonw has no console: without this every print and traceback is lost
    os.chdir(root)
    os.environ["PYTHONPATH"] = str(root / "src")
    make_popen_quiet()
    argv = job_args(job, load_config(data), data)
    log_line(log, job, f"starting telemetry.{job} {' '.join(argv)}")
    sys.argv = [f"telemetry.{job}", *argv]
    try:
        runpy.run_module("telemetry.gateway" if job == "server" else f"telemetry.{job}", run_name="__main__", alter_sys=True)
        code = 0
    except SystemExit as e:
        code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
    except BaseException:
        traceback.print_exc()
        code = 1
    log_line(log, job, f"telemetry.{job} stopped, exit code {code}")
    return code


def _notify(title: str, body: str) -> None:
    try:
        from telemetry.monitor import toast
        toast(title, body)
    except Exception:       # an alert that cannot be shown must never stop the supervisor
        pass


def run_watchdog(root: Optional[Path] = None, sleep=time.sleep) -> int:
    import psutil

    root = Path(root) if root else project_root()
    data = root / "server_data"
    lock = hold_lock(data / "locks" / "watchdog.lock")
    log = open_log(data / "watchdog.log")
    if lock is None:
        log_line(log, "watchdog", "another watchdog is already running; this one exits")
        return LOCK_BUSY
    sys.stdout = sys.stderr = log
    say = lambda m: log_line(log, "watchdog", m)  # noqa: E731
    say(f"started (pid {os.getpid()}), checking every {TICK_S:.0f}s")
    state: dict = {}
    while True:
        try:
            running = {j for p in psutil.process_iter(["cmdline"]) if (j := job_of(p.info.get("cmdline")))}
            tick(state, running, time.monotonic(), lambda j: spawn(j, root), say, lambda j: last_line(data / f"{j}.log"), alert=_notify)
        except Exception:
            say("ERROR in check: " + traceback.format_exc().strip().splitlines()[-1])
        sleep(TICK_S)


def main(argv: Optional[list] = None) -> int:
    a = list(sys.argv[1:] if argv is None else argv)
    if a[:1] == ["watchdog"]:
        return run_watchdog()
    if a[:1] == ["run"] and len(a) == 2 and a[1] in JOBS:
        return run_job(a[1])
    print(f"usage: watchdog | run {{{'|'.join(JOBS)}}}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
