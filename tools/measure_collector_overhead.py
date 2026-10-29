"""
tools/measure_collector_overhead.py — Measure CPU and memory overhead of context collectors.

WRITE ONLY: DO NOT RUN LIVE.
Enforces explicit consent verification via ConsentGate before measuring overhead.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
import time
from typing import List, Optional

from telemetry.collectors import ConsentGate


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Measure telemetry collector CPU and memory overhead")
    parser.add_argument("--agent-dir", type=str, default="", help="Directory containing consent.json")
    parser.add_argument("--iterations", type=int, default=10, help="Number of collection iterations to measure")
    parser.add_argument("--interval", type=float, default=1.0, help="Interval between iterations in seconds")

    args = parser.parse_args(argv)

    # Consent gate check: REFUSE without recorded consent
    agent_dir = Path(args.agent_dir) if args.agent_dir else None
    gate = ConsentGate(agent_dir=agent_dir)
    if not gate.check_consent(print_notice=True):
        sys.stderr.write("Overhead measurement refused: explicit user consent in consent.json is required.\n")
        sys.exit(2)

    # Lazy import psutil and live collectors only after consent is confirmed
    import psutil
    from telemetry.collectors_live import LiveProcessCollector, LiveConnectionCollector

    print(f"Measuring collector overhead over {args.iterations} iterations...")
    proc_collector = LiveProcessCollector()
    conn_collector = LiveConnectionCollector()

    current_proc = psutil.Process()
    cpu_measurements = []
    mem_measurements = []

    for i in range(args.iterations):
        t0 = time.perf_counter()
        cpu0 = current_proc.cpu_percent(interval=None)

        procs = proc_collector.collect()
        conns = conn_collector.collect()

        cpu1 = current_proc.cpu_percent(interval=None)
        mem1 = current_proc.memory_info().rss / (1024.0 * 1024.0)
        t1 = time.perf_counter()

        elapsed_ms = (t1 - t0) * 1000.0
        cpu_measurements.append(cpu1)
        mem_measurements.append(mem1)

        print(
            f"Tick {i+1}/{args.iterations}: elapsed={elapsed_ms:.2f}ms, "
            f"procs={len(procs)}, conns={len(conns)}, mem={mem1:.2f}MB"
        )
        time.sleep(args.interval)

    avg_cpu = sum(cpu_measurements) / len(cpu_measurements) if cpu_measurements else 0.0
    avg_mem = sum(mem_measurements) / len(mem_measurements) if mem_measurements else 0.0
    print(f"Summary: avg_cpu={avg_cpu:.2f}%, avg_mem={avg_mem:.2f}MB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
