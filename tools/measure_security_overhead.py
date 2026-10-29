#!/usr/bin/env python3
"""
tools/measure_security_overhead.py: what does the security sampler cost this laptop? (read-only; sends nothing; needs no server)

  python tools/measure_security_overhead.py --seconds 180

It runs the sampler's own collection loop (same cadence as the real run: fast scan every 5 s, event log every 2 min, posture every
10 min, network every minute, inventory every 5 min, folder watcher on) for the given time and reports:
  * CPU time used by the Python process (exact) and the share of ONE core that is
  * memory: first and last resident size, and the peak
  * PowerShell: how many runs, total and longest wall time. These run in child processes, so the wall time is reported as an upper bound
    on the extra CPU (a child cannot use more than its wall time on one core)
The numbers describe this machine at this moment. Treat them as a measurement, not a guarantee.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import psutil  # noqa: E402

from telemetry import security_sampler as ss  # noqa: E402


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Measure the security sampler's CPU, memory and PowerShell cost (nothing is sent).")
    ap.add_argument("--seconds", type=int, default=180)
    ap.add_argument("--json", help="also write the numbers here")
    a = ap.parse_args(argv)

    ps_runs: List[float] = []
    real = ss.default_runner

    def timed(script: str):
        t = time.perf_counter()
        try:
            return real(script)
        finally:
            ps_runs.append(time.perf_counter() - t)

    me = psutil.Process()
    col = ss.SecurityCollector(runner=timed)
    rss = [me.memory_info().rss]
    cpu0, t0 = time.process_time(), time.perf_counter()
    col.ext.start_files()
    posts = 0
    last_post = -1e9
    try:
        while time.perf_counter() - t0 < a.seconds:
            t = time.perf_counter() - t0
            if col.due_slow():
                col.scan_slow()
            col.ext.scan()
            col.scan_fast()
            col.ext.tick_files()
            if t - last_post >= ss.POST_S:               # build the snapshot as the real loop would; nothing is sent
                col.snapshot("overhead-test")
                last_post, posts = t, posts + 1
            rss.append(me.memory_info().rss)
            time.sleep(ss.FAST_S)
    finally:
        col.ext.stop_files()
    wall, cpu = time.perf_counter() - t0, time.process_time() - cpu0
    out = {
        "seconds": round(wall, 1), "python_cpu_s": round(cpu, 2), "python_cpu_share_of_one_core_pct": round(100 * cpu / wall, 2),
        "rss_mb_first": round(rss[0] / 2**20, 1), "rss_mb_last": round(rss[-1] / 2**20, 1), "rss_mb_peak": round(max(rss) / 2**20, 1),
        "powershell_runs": len(ps_runs), "powershell_wall_total_s": round(sum(ps_runs), 1), "powershell_wall_longest_s": round(max(ps_runs, default=0), 1),
        "powershell_upper_bound_pct_of_one_core": round(100 * sum(ps_runs) / wall, 2), "snapshots_built": posts,
        "logical_cores": psutil.cpu_count(), "platform": sys.platform,
    }
    out["upper_bound_pct_of_whole_machine"] = round((out["python_cpu_share_of_one_core_pct"] + out["powershell_upper_bound_pct_of_one_core"]) / max(1, out["logical_cores"] or 1), 2)
    print(json.dumps(out, indent=1))
    if a.json:
        Path(a.json).write_text(json.dumps(out, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
