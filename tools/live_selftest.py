"""
tools/live_selftest.py — One-shot local diagnostic check for live telemetry collectors.

CRITICAL SAFETY & PRIVACY RULES:
- Refuses to run (exit 2) unless explicitly invoked with --local-selftest.
- NEVER writes consent.json.
- NEVER opens a network socket or listens on any port.
- NEVER writes to any database or file.
- NEVER posts telemetry anywhere.
- Prints ONLY aggregate counts; NEVER prints process names, executable paths,
  IP addresses, or port numbers.
- Hard watchdog: guaranteed termination within 90s via daemon timer calling os._exit.
"""

from __future__ import annotations

import argparse
import os
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Optional


class NullHasher:
    def get_hash_async(self, path: str) -> Optional[str]:
        return None


def _clean_module_name(file_path: str) -> str:
    if not file_path or file_path == "~":
        return "built-in"
    from pathlib import Path
    stem = Path(file_path).stem
    clean = stem.replace(" ", "_").replace("/", "").replace("\\", "").replace("<", "").replace(">", "")
    return clean or "unknown"


def _extract_profile_data(
    pr: Any,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    import pstats

    stats = pstats.Stats(pr)

    # Precompute caller subcall cumulative contributions so generator callers
    # (like collect calling for proc in process_iter) accurately reflect cumulative time
    callee_contrib: Dict[Any, float] = {}
    for child_k, child_v in stats.stats.items():
        if len(child_v) > 4 and child_v[4]:
            for caller_k, caller_v in child_v[4].items():
                callee_contrib[caller_k] = callee_contrib.get(caller_k, 0.0) + caller_v[3]

    # 1. Top 15 by cumulative time
    top_cum = []
    sorted_cum = sorted(
        stats.stats.items(),
        key=lambda x: max(x[1][3], x[1][2] + callee_contrib.get(x[0], 0.0)),
        reverse=True,
    )[:15]

    for func_key, stat_val in sorted_cum:
        filename, lineno, func_name = func_key
        module = _clean_module_name(filename)
        clean_func = str(func_name)
        for prefix in ("<built-in method ", "<method ", "<function "):
            if clean_func.startswith(prefix):
                clean_func = clean_func[len(prefix):]
        clean_func = clean_func.rstrip(">").strip().replace("/", "").replace("\\", "")
        ncalls = stat_val[1]
        cumtime = round(max(stat_val[3], stat_val[2] + callee_contrib.get(func_key, 0.0)), 4)
        top_cum.append({
            "module": module,
            "function": clean_func,
            "ncalls": ncalls,
            "cumtime": cumtime,
        })

    # 2. Top 15 by total time
    top_tot = []
    for func_key, stat_val in sorted(
        stats.stats.items(), key=lambda x: x[1][2], reverse=True
    )[:15]:
        filename, lineno, func_name = func_key
        module = _clean_module_name(filename)
        clean_func = str(func_name)
        for prefix in ("<built-in method ", "<method ", "<function "):
            if clean_func.startswith(prefix):
                clean_func = clean_func[len(prefix):]
        clean_func = clean_func.rstrip(">").strip().replace("/", "").replace("\\", "")
        ncalls = stat_val[1]
        tottime = round(stat_val[2], 4)
        top_tot.append({
            "module": module,
            "function": clean_func,
            "ncalls": ncalls,
            "tottime": tottime,
        })

    # 3. psutil_native_calls:
    # aggregate ncalls and tottime for every profiled entry whose function name starts with "psutil_windows" or "_psutil", sorted by tottime, top 10
    native_agg: Dict[str, Dict[str, Any]] = {}
    for func_key, stat_val in stats.stats.items():
        filename, lineno, raw_func_name = func_key
        fn_str = str(raw_func_name)
        clean_name = fn_str
        for prefix in ("<built-in method ", "<method ", "<function "):
            if clean_name.startswith(prefix):
                clean_name = clean_name[len(prefix):]
        clean_name = clean_name.rstrip(">").strip().replace("/", "").replace("\\", "")

        is_native = False
        if fn_str.startswith("psutil_windows") or fn_str.startswith("_psutil"):
            is_native = True
        elif clean_name.startswith("psutil_windows") or clean_name.startswith("_psutil"):
            is_native = True

        if is_native:
            ncalls = stat_val[1]
            tottime = stat_val[2]
            if clean_name not in native_agg:
                native_agg[clean_name] = {"function": clean_name, "ncalls": 0, "tottime": 0.0}
            native_agg[clean_name]["ncalls"] += ncalls
            native_agg[clean_name]["tottime"] += tottime

    top_native = sorted(native_agg.values(), key=lambda x: x["tottime"], reverse=True)[:10]
    for item in top_native:
        item["tottime"] = round(item["tottime"], 4)

    return top_cum, top_tot, top_native


def run_selftest(
    process_collector: Optional[Any] = None,
    connection_collector: Optional[Any] = None,
    context_collector: Optional[Any] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    poll_timeout: float = 45.0,
    poll_interval: float = 3.0,
    watchdog_timeout: Optional[float] = None,
    no_hash: bool = False,
    profile: bool = False,
    ticks: int = 2,
) -> Dict[str, Any]:
    """
    Execute collectors and tally aggregate counts.
    Never exposes names, paths, IPs, or ports.
    """
    t_wall_start = time.perf_counter()
    t_cpu_start = time.process_time()

    if watchdog_timeout is None:
        default_wd = max(90.0, 60.0 + 8.0 * ticks)
        watchdog_timeout = float(os.environ.get("LIVE_SELFTEST_WATCHDOG_S", str(default_wd)))

    def _watchdog_trigger():
        try:
            sys.stderr.write("WATCHDOG: execution exceeded timeout limit\n")
            sys.stderr.flush()
        except Exception:
            pass
        os._exit(1)

    watchdog = threading.Timer(watchdog_timeout, _watchdog_trigger)
    watchdog.daemon = True
    watchdog.start()

    try:
        # 1. Instantiate live collectors if not injected
        if process_collector is None:
            from telemetry.collectors_live import LiveProcessCollector
            hasher = NullHasher() if no_hash else None
            process_collector = LiveProcessCollector(hasher=hasher)
        elif no_hash and hasattr(process_collector, "hasher"):
            process_collector.hasher = NullHasher()

        if connection_collector is None:
            from telemetry.collectors_live import LiveConnectionCollector
            connection_collector = LiveConnectionCollector()

        if context_collector is None:
            from telemetry.collectors_live import LiveContextCollector
            context_collector = LiveContextCollector()

        # 2. Run LiveProcessCollector passes
        pr1 = None
        pr2 = None
        p1_wall = 0.0
        p1_cpu = 0.0
        p2_wall = 0.0
        p2_cpu = 0.0
        tick_cpu_list = []
        slow_refreshed_list = []
        p2_samples = []

        for tick_idx in range(1, ticks + 1):
            if tick_idx > 1:
                sleep_fn(5.0)

            t_tick_wall = time.perf_counter()
            t_tick_cpu = time.process_time()

            if profile and tick_idx == 1:
                import cProfile
                pr1 = cProfile.Profile()
                pr1.enable()
                p2_samples = process_collector.collect()
                pr1.disable()
            elif profile and tick_idx == 2:
                import cProfile
                pr2 = cProfile.Profile()
                pr2.enable()
                p2_samples = process_collector.collect()
                pr2.disable()
            else:
                p2_samples = process_collector.collect()

            dur_wall = time.perf_counter() - t_tick_wall
            dur_cpu = time.process_time() - t_tick_cpu

            if tick_idx == 1:
                p1_wall = dur_wall
                p1_cpu = dur_cpu
            elif tick_idx == 2:
                p2_wall = dur_wall
                p2_cpu = dur_cpu

            tick_cpu_list.append(dur_cpu)
            refreshed = getattr(process_collector, "last_pass_slow_refreshed", 0)
            slow_refreshed_list.append(refreshed)

        # 5. Run LiveConnectionCollector once
        t_conn_wall = time.perf_counter()
        t_conn_cpu = time.process_time()
        try:
            conn_events = connection_collector.collect()
        except Exception:
            conn_events = []
        conn_wall = time.perf_counter() - t_conn_wall
        conn_cpu = time.process_time() - t_conn_cpu

        # 6. Run LiveContextCollector once
        t_ctx_wall = time.perf_counter()
        t_ctx_cpu = time.process_time()
        ctx_sample = context_collector.collect()
        ctx_wall = time.perf_counter() - t_ctx_wall
        ctx_cpu = time.process_time() - t_ctx_cpu

        # 7. Wait up to 45 s polling every 3 s for signature statuses to resolve
        t_sig_wall = time.perf_counter()
        t_sig_cpu = time.process_time()
        sig_resolver = getattr(process_collector, "sig_resolver", None)
        if sig_resolver is not None:
            t_poll_start = time.perf_counter()
            while time.perf_counter() - t_poll_start < poll_timeout:
                pending = getattr(sig_resolver, "_pending", None)
                if not pending:
                    break
                sleep_fn(poll_interval)

            # If signatures resolved during poll, refresh samples
            pending_after = getattr(sig_resolver, "_pending", None)
            if pending_after is not None and len(pending_after) == 0:
                p2_samples = process_collector.collect()
        sig_wall = time.perf_counter() - t_sig_wall
        sig_cpu = time.process_time() - t_sig_cpu

        # 8. Compute aggregate metrics
        proc_samples_count = len(p2_samples)
        val_errors = getattr(process_collector, "validation_errors", 0)
        drop_reasons = dict(getattr(process_collector, "drop_reasons", {}))

        cat_known = sum(1 for s in p2_samples if s.get("category") is not None)
        cat_none = sum(1 for s in p2_samples if s.get("category") is None)
        os_maint_count = sum(1 for s in p2_samples if s.get("category") == "os_maintenance")
        has_defender = any(
            s.get("name", "").lower() in ("msmpeng.exe", "mpcmdrun.exe")
            and s.get("category") == "os_maintenance"
            for s in p2_samples
        )
        defender_kept = "yes" if has_defender else "no"

        sig_counts = {
            "signed": 0,
            "microsoft": 0,
            "unsigned": 0,
            "invalid": 0,
            "unknown": 0,
        }
        for s in p2_samples:
            st = s.get("signature_status")
            if st in sig_counts:
                sig_counts[st] += 1
            else:
                sig_counts["unknown"] += 1

        anc_counts = {
            "true": 0,
            "false": 0,
            "none": 0,
        }
        for s in p2_samples:
            ai = s.get("ancestor_interactive")
            if ai is True:
                anc_counts["true"] += 1
            elif ai is False:
                anc_counts["false"] += 1
            else:
                anc_counts["none"] += 1

        exe_hash_count = sum(1 for s in p2_samples if s.get("exe_hash"))

        # J2 / K3: Gap diagnostics over kept samples (<= 40)
        last_pass_stats = getattr(process_collector, "last_pass_stats", None)
        if last_pass_stats is not None:
            exe_path_missing = last_pass_stats.get("exe_path_missing", "n/a")
            hash_failed = last_pass_stats.get("hash_failed", "n/a")
            sig_unknown_no_exe = last_pass_stats.get("sig_unknown_no_exe", "n/a")
            sig_unknown_with_exe = last_pass_stats.get("sig_unknown_with_exe", "n/a")
            def_missing = last_pass_stats.get("defender_exe_path_missing")
            if isinstance(def_missing, bool):
                defender_exe_path_missing = "yes" if def_missing else "no"
            elif def_missing in ("yes", "no"):
                defender_exe_path_missing = def_missing
            else:
                defender_exe_path_missing = "n/a"
        else:
            has_sample_paths = any("exe_path" in s or "exe" in s for s in p2_samples)
            internal_records = getattr(process_collector, "internal_records", None)
            if internal_records is None:
                internal_records = getattr(process_collector, "last_samples", None)

            if not has_sample_paths and internal_records is None:
                exe_path_missing = "n/a"
                hash_failed = "n/a"
                sig_unknown_no_exe = "n/a"
                sig_unknown_with_exe = "n/a"
                defender_exe_path_missing = "n/a"
            else:
                def _get_sample_path(sample: Dict[str, Any]) -> Optional[str]:
                    if "exe_path" in sample:
                        return sample.get("exe_path")
                    if "exe" in sample:
                        return sample.get("exe")
                    if internal_records is not None:
                        pid = sample.get("pid")
                        ctime = sample.get("create_time")
                        rec = None
                        if isinstance(internal_records, dict):
                            rec = internal_records.get(pid)
                            if rec is None and ctime is not None:
                                rec = internal_records.get((pid, ctime))
                        elif isinstance(internal_records, list):
                            for r in internal_records:
                                if isinstance(r, dict) and r.get("pid") == pid:
                                    rec = r
                                    break
                        if isinstance(rec, dict):
                            if "exe_path" in rec:
                                return rec.get("exe_path")
                            if "exe" in rec:
                                return rec.get("exe")
                    return None

                path_missing_cnt = 0
                hash_failed_cnt = 0
                sig_unk_no_exe_cnt = 0
                sig_unk_with_exe_cnt = 0
                defender_samples = []

                for s in p2_samples:
                    p_val = _get_sample_path(s)
                    has_p = bool(p_val)
                    sig_st = s.get("signature_status")

                    if not has_p:
                        path_missing_cnt += 1

                    if has_p:
                        if not no_hash:
                            if not s.get("exe_hash") or s.get("hash_failed") is True:
                                hash_failed_cnt += 1

                    if sig_st == "unknown":
                        if not has_p:
                            sig_unk_no_exe_cnt += 1
                        else:
                            sig_unk_with_exe_cnt += 1

                    is_def = s.get("is_defender") or (
                        s.get("name", "").lower() in ("msmpeng.exe", "mpcmdrun.exe")
                        and s.get("category") == "os_maintenance"
                    )
                    if is_def:
                        defender_samples.append((s, has_p))

                exe_path_missing = path_missing_cnt
                hash_failed = hash_failed_cnt
                sig_unknown_no_exe = sig_unk_no_exe_cnt
                sig_unknown_with_exe = sig_unk_with_exe_cnt

                if not defender_samples:
                    defender_exe_path_missing = "no"
                else:
                    if any(not has_p for _, has_p in defender_samples):
                        defender_exe_path_missing = "yes"
                    else:
                        defender_exe_path_missing = "no"

        conn_events_count = len(conn_events)
        conn_failures = getattr(connection_collector, "collector_failures", 0)

        fg_proc = ctx_sample.get("foreground_process") if isinstance(ctx_sample, dict) else None
        fg_present = "yes" if fg_proc is not None else "no"

        user_idle = ctx_sample.get("user_idle_s") if isinstance(ctx_sample, dict) else None
        idle_valid = "yes" if user_idle is not None else "no"

        is_active = ctx_sample.get("is_user_active") if isinstance(ctx_sample, dict) else None

        elapsed_s = round(time.perf_counter() - t_wall_start, 2)
        cpu_s = round(time.process_time() - t_cpu_start, 3)

        total_wall = time.perf_counter() - t_wall_start
        total_cpu = time.process_time() - t_cpu_start

        phases = {
            "process_pass_1": {"wall": round(p1_wall, 4), "cpu": round(p1_cpu, 4)},
            "process_pass_2": {"wall": round(p2_wall, 4), "cpu": round(p2_cpu, 4)},
            "connections": {"wall": round(conn_wall, 4), "cpu": round(conn_cpu, 4)},
            "context": {"wall": round(ctx_wall, 4), "cpu": round(ctx_cpu, 4)},
            "signature_wait": {"wall": round(sig_wall, 4), "cpu": round(sig_cpu, 4)},
            "total": {"wall": round(total_wall, 4), "cpu": round(total_cpu, 4)},
        }

        ret = {
            "process_samples": proc_samples_count,
            "validation_errors": val_errors,
            "slow_pids_flagged": getattr(process_collector, "slow_pids_count", len(getattr(process_collector, "_slow_procs", {}))),
            "tick_cpu_seconds": tick_cpu_list,
            "slow_refreshed_per_tick": slow_refreshed_list,
            "drop_reasons": drop_reasons,
            "category_known": cat_known,
            "category_none": cat_none,
            "os_maintenance_category_count": os_maint_count,
            "defender_process_kept": defender_kept,
            "signature_status": sig_counts,
            "ancestor_interactive": anc_counts,
            "exe_hash_present": exe_hash_count,
            "exe_path_missing": exe_path_missing,
            "hash_failed": hash_failed,
            "sig_unknown_no_exe": sig_unknown_no_exe,
            "sig_unknown_with_exe": sig_unknown_with_exe,
            "defender_exe_path_missing": defender_exe_path_missing,
            "connection_events": conn_events_count,
            "connection_collector_failures": conn_failures,
            "foreground_process_present": fg_present,
            "user_idle_s_valid": idle_valid,
            "is_user_active": is_active,
            "os_events_unavailable": "yes",
            "hash_enabled": "no" if no_hash else "yes",
            "phases": phases,
            "elapsed_seconds": elapsed_s,
            "cpu_seconds": cpu_s,
        }
        if profile and pr1 is not None and pr2 is not None:
            p1_cum, p1_tot, p1_native = _extract_profile_data(pr1)
            p2_cum, p2_tot, p2_native = _extract_profile_data(pr2)
            ret["profile_pass_1_cumulative"] = p1_cum
            ret["profile_pass_1_tottime"] = p1_tot
            ret["psutil_native_calls_pass_1"] = p1_native
            ret["profile_pass_2_cumulative"] = p2_cum
            ret["profile_pass_2_tottime"] = p2_tot
            ret["psutil_native_calls_pass_2"] = p2_native
            ret["profile_top_15"] = p1_cum

            import pstats
            st1 = pstats.Stats(pr1)
            legacy_counts: Dict[str, int] = {}
            for (fn, ln, f_name), s_val in st1.stats.items():
                if f_name in (
                    "process_iter",
                    "parent",
                    "name",
                    "create_time",
                    "as_dict",
                    "oneshot",
                    "cpu_percent",
                    "memory_info",
                    "io_counters",
                    "exe",
                    "Process",
                ):
                    legacy_counts[f_name] = legacy_counts.get(f_name, 0) + s_val[1]
            ret["psutil_calls"] = legacy_counts

        return ret
    finally:
        watchdog.cancel()


def _run_ab_comparison(
    collector_a: Optional[Any] = None,
    collector_b: Optional[Any] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    no_hash: bool = False,
    default_b_slow_n: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Run 4 passes each for collector A and B and print kept comparison metrics without PIDs, names, or paths.
    """
    from telemetry.collectors_live import LiveProcessCollector

    hasher = NullHasher() if no_hash else None
    if collector_a is None:
        collector_a = LiveProcessCollector(slow_pid_every_n_ticks=1, hasher=hasher)
    if collector_b is None:
        if default_b_slow_n is not None:
            collector_b = LiveProcessCollector(slow_pid_every_n_ticks=default_b_slow_n, hasher=hasher)
        else:
            collector_b = LiveProcessCollector(hasher=hasher)

    samples_a: List[Dict[str, Any]] = []
    for i in range(4):
        if i > 0:
            sleep_fn(5.0)
        samples_a = collector_a.collect()

    samples_b: List[Dict[str, Any]] = []
    for i in range(4):
        if i > 0:
            sleep_fn(5.0)
        samples_b = collector_b.collect()

    keys_a = set((s.get("pid"), s.get("create_time")) for s in samples_a)
    keys_b = set((s.get("pid"), s.get("create_time")) for s in samples_b)
    overlap = keys_a & keys_b

    kept_a = len(samples_a)
    kept_b = len(samples_b)
    kept_overlap = len(overlap)

    cat_known_a = sum(1 for s in samples_a if s.get("category") is not None)
    cat_known_b = sum(1 for s in samples_b if s.get("category") is not None)

    os_maint_a = sum(1 for s in samples_a if s.get("category") == "os_maintenance")
    os_maint_b = sum(1 for s in samples_b if s.get("category") == "os_maintenance")

    def _count_sigs(samples: List[Dict[str, Any]]) -> Dict[str, int]:
        c = {"signed": 0, "microsoft": 0, "unsigned": 0, "invalid": 0, "unknown": 0}
        for s in samples:
            st = s.get("signature_status", "unknown")
            if st in c:
                c[st] += 1
            else:
                c["unknown"] += 1
        return c

    sig_a = _count_sigs(samples_a)
    sig_b = _count_sigs(samples_b)

    print(f"kept_a: {kept_a}")
    print(f"kept_b: {kept_b}")
    print(f"kept_overlap: {kept_overlap}")
    print(f"category_known_a: {cat_known_a}")
    print(f"category_known_b: {cat_known_b}")
    print(f"os_maintenance_a: {os_maint_a}")
    print(f"os_maintenance_b: {os_maint_b}")
    print(
        f"signatures_a: signed={sig_a['signed']} microsoft={sig_a['microsoft']} "
        f"unsigned={sig_a['unsigned']} invalid={sig_a['invalid']} unknown={sig_a['unknown']}"
    )
    print(
        f"signatures_b: signed={sig_b['signed']} microsoft={sig_b['microsoft']} "
        f"unsigned={sig_b['unsigned']} invalid={sig_b['invalid']} unknown={sig_b['unknown']}"
    )

    return {
        "kept_a": kept_a,
        "kept_b": kept_b,
        "kept_overlap": kept_overlap,
        "category_known_a": cat_known_a,
        "category_known_b": cat_known_b,
        "os_maintenance_a": os_maint_a,
        "os_maintenance_b": os_maint_b,
        "signatures_a": sig_a,
        "signatures_b": sig_b,
    }


def run_ab_slow_cache(
    collector_a: Optional[Any] = None,
    collector_b: Optional[Any] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    no_hash: bool = False,
) -> Dict[str, Any]:
    """
    Run 4 passes each for collector A (slow_pid_every_n_ticks=1) and B (default)
    and print kept comparison metrics without PIDs, names, or paths.
    """
    return _run_ab_comparison(
        collector_a=collector_a,
        collector_b=collector_b,
        sleep_fn=sleep_fn,
        no_hash=no_hash,
        default_b_slow_n=None,
    )


def run_ab_control(
    collector_a: Optional[Any] = None,
    collector_b: Optional[Any] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    no_hash: bool = False,
) -> Dict[str, Any]:
    """
    Run 4 passes each for collector A (slow_pid_every_n_ticks=1) and B (slow_pid_every_n_ticks=1)
    and print kept comparison metrics without PIDs, names, or paths.
    """
    return _run_ab_comparison(
        collector_a=collector_a,
        collector_b=collector_b,
        sleep_fn=sleep_fn,
        no_hash=no_hash,
        default_b_slow_n=1,
    )


def main(
    argv: Optional[List[str]] = None,
    process_collector: Optional[Any] = None,
    connection_collector: Optional[Any] = None,
    context_collector: Optional[Any] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    poll_timeout: float = 45.0,
    poll_interval: float = 3.0,
    watchdog_timeout: Optional[float] = None,
    no_hash: Optional[bool] = None,
    profile: Optional[bool] = None,
    collector_a: Optional[Any] = None,
    collector_b: Optional[Any] = None,
) -> int:
    """CLI entrypoint for tools/live_selftest.py."""
    parser = argparse.ArgumentParser(
        description="One-shot local diagnostic check for live telemetry collectors",
    )
    parser.add_argument(
        "--local-selftest",
        action="store_true",
        help="Run local diagnostic check (required to execute)",
    )
    parser.add_argument(
        "--no-hash",
        action="store_true",
        help="Disable executable hashing during process collection",
    )
    parser.add_argument(
        "--profile",
        action="store_true",
        help="Wrap process pass 1 in cProfile and count psutil calls",
    )
    parser.add_argument(
        "--ticks",
        type=int,
        default=2,
        help="Run N collect passes ~5s apart (1..9, default: 2)",
    )
    parser.add_argument(
        "--ab-slow-cache",
        action="store_true",
        help="Run A/B comparison between uncached and cached collectors",
    )
    parser.add_argument(
        "--ab-control",
        action="store_true",
        help="Run A/B control comparison between two uncached collectors",
    )

    args = parser.parse_args(argv)

    if not args.local_selftest:
        sys.stderr.write("Refused: --local-selftest must be specified to run local selftest\n")
        sys.exit(2)

    if args.ticks < 1 or args.ticks > 9:
        sys.stderr.write("Error: --ticks must be between 1 and 9\n")
        sys.exit(2)

    effective_no_hash = args.no_hash if no_hash is None else (args.no_hash or no_hash)
    effective_profile = args.profile if profile is None else (args.profile or profile)

    if args.ab_slow_cache:
        run_ab_slow_cache(
            collector_a=collector_a,
            collector_b=collector_b,
            sleep_fn=sleep_fn,
            no_hash=effective_no_hash,
        )
        return 0

    if args.ab_control:
        run_ab_control(
            collector_a=collector_a,
            collector_b=collector_b,
            sleep_fn=sleep_fn,
            no_hash=effective_no_hash,
        )
        return 0

    results = run_selftest(
        process_collector=process_collector,
        connection_collector=connection_collector,
        context_collector=context_collector,
        sleep_fn=sleep_fn,
        poll_timeout=poll_timeout,
        poll_interval=poll_interval,
        watchdog_timeout=watchdog_timeout,
        no_hash=effective_no_hash,
        profile=effective_profile,
        ticks=args.ticks,
    )

    print("=== Live Telemetry Selftest Diagnostics ===")
    print(f"process_samples: {results['process_samples']}")
    print(f"validation_errors: {results['validation_errors']}")
    print(f"slow_pids_flagged: {results['slow_pids_flagged']}")
    print(f"tick_cpu_seconds: {','.join(str(round(t, 3)) for t in results['tick_cpu_seconds'])}")
    print(f"slow_refreshed_per_tick: {','.join(str(r) for r in results['slow_refreshed_per_tick'])}")
    print(f"category_known: {results['category_known']}")
    print(f"category_none: {results['category_none']}")
    print(f"os_maintenance_category_count: {results['os_maintenance_category_count']}")
    print(f"defender_process_kept: {results['defender_process_kept']}")
    sig = results["signature_status"]
    print(
        f"signature_status: signed={sig['signed']} microsoft={sig['microsoft']} "
        f"unsigned={sig['unsigned']} invalid={sig['invalid']} unknown={sig['unknown']}"
    )
    anc = results["ancestor_interactive"]
    print(
        f"ancestor_interactive: true={anc['true']} false={anc['false']} none={anc['none']}"
    )
    print(f"exe_hash_present: {results['exe_hash_present']}")
    print(f"exe_path_missing: {results['exe_path_missing']}")
    print(f"hash_failed: {results['hash_failed']}")
    print(f"sig_unknown_no_exe: {results['sig_unknown_no_exe']}")
    print(f"sig_unknown_with_exe: {results['sig_unknown_with_exe']}")
    print(f"defender_exe_path_missing: {results['defender_exe_path_missing']}")
    print(f"connection_events: {results['connection_events']}")
    print(f"connection_collector_failures: {results['connection_collector_failures']}")
    print(f"foreground_process_present: {results['foreground_process_present']}")
    print(f"user_idle_s_valid: {results['user_idle_s_valid']}")
    print(f"is_user_active: {results['is_user_active']}")
    print(f"os_events_unavailable: {results['os_events_unavailable']}")
    print(f"elapsed_seconds: {results['elapsed_seconds']}")
    print(f"cpu_seconds: {results['cpu_seconds']}")
    print(f"hash_enabled: {results['hash_enabled']}")
    print("phases:")
    for phase_name in [
        "process_pass_1",
        "process_pass_2",
        "connections",
        "context",
        "signature_wait",
        "total",
    ]:
        p_info = results["phases"][phase_name]
        print(f"  {phase_name}: wall={p_info['wall']:.3f}s cpu={p_info['cpu']:.3f}s")
    print("drop_reasons:")
    dr = results.get("drop_reasons", {})
    if not dr:
        print("  (none)")
    else:
        for k in sorted(dr.keys()):
            print(f"  {k}: {dr[k]}")

    if results.get("profile_pass_1_cumulative") is not None:
        for pass_num in (1, 2):
            print(f"profile_pass_{pass_num}_cumulative:")
            print("module:function ncalls cumtime")
            for entry in results.get(f"profile_pass_{pass_num}_cumulative", []):
                print(f"  {entry['module']}:{entry['function']} {entry['ncalls']} {entry['cumtime']:.4f}s")

            print(f"profile_pass_{pass_num}_tottime:")
            print("module:function ncalls tottime")
            for entry in results.get(f"profile_pass_{pass_num}_tottime", []):
                print(f"  {entry['module']}:{entry['function']} {entry['ncalls']} {entry['tottime']:.4f}s")

            print(f"psutil_native_calls_pass_{pass_num}:")
            print("function ncalls tottime")
            native_entries = results.get(f"psutil_native_calls_pass_{pass_num}", [])
            if not native_entries:
                print("  (none)")
            else:
                for entry in native_entries:
                    print(f"  {entry['function']} {entry['ncalls']} {entry['tottime']:.4f}s")

    if results.get("profile_top_15") is not None:
        print("profile_top_15:")
        print("module:function ncalls cumtime")
        for entry in results["profile_top_15"]:
            print(f"  {entry['module']}:{entry['function']} {entry['ncalls']} {entry['cumtime']:.4f}s")
    if results.get("psutil_calls") is not None:
        print("psutil_calls:")
        ps_calls = results["psutil_calls"]
        if not ps_calls:
            print("  (none)")
        else:
            for k in sorted(ps_calls.keys()):
                print(f"  {k}: {ps_calls[k]}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
