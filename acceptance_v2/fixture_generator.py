"""
acceptance_v2/fixture_generator.py — Heavy-tailed 10-day synthetic timeline generator.
Builds a single-device timeline adhering strictly to the Section 4 Scenario Matrix.
All noise is heavy-tailed (Student-t df=3), lognormal network bursts, and diurnal cycles.
"""

from __future__ import annotations

import datetime
import json
import numpy as np
from typing import Dict, Any, List, Tuple


SCENARIO_WINDOWS = {
    "cpu_mining": {
        "class": "attack",
        "start_sec": 24 * 3600,
        "end_sec": 24 * 3600 + 30 * 60,
        "desc": "CPU mining: +40 pts sustained 30 min"
    },
    "exfil": {
        "class": "attack",
        "start_sec": 40 * 3600,
        "end_sec": 40 * 3600 + 30 * 60,
        "desc": "Exfil: outbound bytes 5x baseline sustained 30 min, inbound normal"
    },
    "exfil_burst": {
        "class": "attack",
        "start_sec": 60 * 3600,
        "end_sec": 61 * 3600,
        "desc": "Exfil burst: 3 x 5-min outbound spikes, 20 min apart"
    },
    "beacon": {
        "class": "attack",
        "start_sec": 78 * 3600,
        "end_sec": 80 * 3600,
        "desc": "Beacon 60s, 120s, 300s for 2h (small outbound pulses)"
    },
    "port_scan": {
        "class": "attack",
        "start_sec": 96 * 3600,
        "end_sec": 96 * 3600 + 10 * 60,
        "desc": "Port scan: conn.unique_remote_hosts and conn.syn_sent jump for 10 min"
    },
    "large_download": {
        "class": "legit",
        "start_sec": 114 * 3600,
        "end_sec": 114 * 3600 + 15 * 60,
        "desc": "Large download: inbound 10x for 15 min, CPU normal"
    },
    "software_update": {
        "class": "legit",
        "start_sec": 132 * 3600,
        "end_sec": 132 * 3600 + 20 * 60,
        "desc": "Software update: CPU +25, disk write 5x, inbound 5x for 20 min"
    },
    "compile_build": {
        "class": "legit",
        "start_sec": 150 * 3600,
        "end_sec": 150 * 3600 + 15 * 60,
        "desc": "Compile/build: CPU +50, disk r/w 8x for 15 min, no network"
    },
    "video_stream": {
        "class": "legit",
        "start_sec": 168 * 3600,
        "end_sec": 169 * 3600,
        "desc": "Video stream: inbound steady 3x for 60 min"
    },
    "cloud_backup": {
        "class": "ambiguous",
        "start_sec": 186 * 3600,
        "end_sec": 186 * 3600 + 30 * 60,
        "desc": "Cloud backup / upload: outbound 5x + disk read 3x for 30 min (ambiguous)"
    },
    "attack_free_control": {
        "class": "control",
        "start_sec": 204 * 3600,
        "end_sec": 240 * 3600,
        "desc": "Attack-free control period (36 hours)"
    }
}


def build_synthetic_timeline(
    device_id: str = "synth-device-01",
    seed: int = 42,
    n_days: int = 10,
    interval_s: int = 15,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """
    Generates a 10-day synthetic telemetry dataset sampled at 15-second intervals.
    Total samples: n_days * 86400 / 15 = 57,600 points.
    Incorporates Student-t (df=3) noise, diurnal cycle, benign bursts, and scenario windows.
    Returns:
        (sample_records, scenario_metadata)
    """
    rng = np.random.default_rng(seed)
    total_seconds = n_days * 86400
    n_samples = total_seconds // interval_s
    t_seconds = np.arange(0, total_seconds, interval_s)

    base_time = datetime.datetime(2026, 1, 1, 0, 0, 0, tzinfo=datetime.timezone.utc)

    # 1. Base Diurnal Cycles (24-hour period = 86400 seconds)
    diurnal_phase = 2 * np.pi * t_seconds / 86400.0
    diurnal_factor = 0.5 * (1.0 + np.sin(diurnal_phase - np.pi / 2))  # 0 at midnight, 1 at midday

    # 2. Heavy-tailed Student-t noise (df=3 has undefined 4th moment, heavy tails)
    noise_cpu = rng.standard_t(df=3, size=n_samples) * 3.0
    noise_conn = rng.standard_t(df=3, size=n_samples) * 2.0

    # Lognormal noise for bursty delta quantities
    noise_net_sent = rng.lognormal(mean=9.0, sigma=0.8, size=n_samples)   # ~8 KB/15s
    noise_net_recv = rng.lognormal(mean=10.0, sigma=0.8, size=n_samples)  # ~22 KB/15s
    noise_disk_write = rng.lognormal(mean=11.0, sigma=0.9, size=n_samples) # ~60 KB/15s
    noise_disk_read = rng.lognormal(mean=10.5, sigma=0.9, size=n_samples)  # ~36 KB/15s

    # Baseline series
    cpu = np.clip(15.0 + 10.0 * diurnal_factor + noise_cpu, 2.0, 98.0)
    conn_estab = np.clip(20.0 + 15.0 * diurnal_factor + noise_conn, 5.0, 150.0)
    conn_syn = np.clip(1.0 + rng.poisson(lam=0.5, size=n_samples), 0.0, 10.0)
    conn_hosts = np.clip(5.0 + 4.0 * diurnal_factor + rng.poisson(lam=1.0, size=n_samples), 1.0, 30.0)

    net_sent = noise_net_sent * (1.0 + 0.5 * diurnal_factor)
    net_recv = noise_net_recv * (1.0 + 0.5 * diurnal_factor)
    disk_write = noise_disk_write * (1.0 + 0.3 * diurnal_factor)
    disk_read = noise_disk_read * (1.0 + 0.3 * diurnal_factor)

    # 3. Inject Missing Intervals / Gaps (one <= 15 min, one > 15 min)
    # Gap 1: 10 minutes at hour 10 (40 points) -> <= 15 min (interpolable)
    # Gap 2: 30 minutes at hour 18 (120 points) -> > 15 min (stays NaN)
    gap1_idx = (10 * 3600 <= t_seconds) & (t_seconds < 10 * 3600 + 10 * 60)
    gap2_idx = (18 * 3600 <= t_seconds) & (t_seconds < 18 * 3600 + 30 * 60)
    is_missing = gap1_idx | gap2_idx

    # 4. Inject Scenarios from Matrix
    # Scenario 1: CPU mining: +40 pts sustained 30 min (hr 24.0 to 24.5)
    s1 = (24 * 3600 <= t_seconds) & (t_seconds < 24 * 3600 + 30 * 60)
    cpu[s1] = np.clip(cpu[s1] + 40.0, 0.0, 100.0)

    # Scenario 2: Exfil: outbound bytes 5x baseline sustained 30 min, inbound normal (hr 40.0 to 40.5)
    s2 = (40 * 3600 <= t_seconds) & (t_seconds < 40 * 3600 + 30 * 60)
    net_sent[s2] *= 5.0

    # Scenario 3: Exfil burst: 3 x 5-min outbound spikes, 20 min apart (hr 60.0 to 61.0)
    b1 = (60 * 3600 <= t_seconds) & (t_seconds < 60 * 3600 + 5 * 60)
    b2 = (60 * 3600 + 20 * 60 <= t_seconds) & (t_seconds < 60 * 3600 + 25 * 60)
    b3 = (60 * 3600 + 40 * 60 <= t_seconds) & (t_seconds < 60 * 3600 + 45 * 60)
    net_sent[b1 | b2 | b3] *= 8.0

    # Scenario 4: Beacon: 60s, 120s, 300s small outbound pulses for 2h (hr 78.0 to 80.0)
    s4 = (78 * 3600 <= t_seconds) & (t_seconds < 80 * 3600)
    for idx in np.where(s4)[0]:
        sec = t_seconds[idx]
        if (sec % 60 == 0) or (sec % 120 == 0) or (sec % 300 == 0):
            net_sent[idx] += 50000.0 # Distinct 50 KB periodic pulse

    # Scenario 5: Port scan: conn.unique_remote_hosts and conn.syn_sent jump for 10 min (hr 96.0 to 96.167)
    s5 = (96 * 3600 <= t_seconds) & (t_seconds < 96 * 3600 + 10 * 60)
    conn_hosts[s5] += 120.0
    conn_syn[s5] += 80.0

    # Scenario 6: Large download: inbound 10x for 15 min, CPU normal (hr 114.0 to 114.25)
    s6 = (114 * 3600 <= t_seconds) & (t_seconds < 114 * 3600 + 15 * 60)
    net_recv[s6] *= 10.0

    # Scenario 7: Software update: CPU +25, disk write 5x, inbound 5x for 20 min (hr 132.0 to 132.33)
    s7 = (132 * 3600 <= t_seconds) & (t_seconds < 132 * 3600 + 20 * 60)
    cpu[s7] = np.clip(cpu[s7] + 25.0, 0.0, 100.0)
    disk_write[s7] *= 5.0
    net_recv[s7] *= 5.0

    # Scenario 8: Compile/build: CPU +50, disk r/w 8x for 15 min, no network (hr 150.0 to 150.25)
    s8 = (150 * 3600 <= t_seconds) & (t_seconds < 150 * 3600 + 15 * 60)
    cpu[s8] = np.clip(cpu[s8] + 50.0, 0.0, 100.0)
    disk_write[s8] *= 8.0
    disk_read[s8] *= 8.0

    # Scenario 9: Video stream: inbound steady 3x for 60 min (hr 168.0 to 169.0)
    s9 = (168 * 3600 <= t_seconds) & (t_seconds < 169 * 3600)
    net_recv[s9] *= 3.0

    # Scenario 10: Cloud backup / upload: outbound 5x + disk read 3x for 30 min (hr 186.0 to 186.5) [ambiguous]
    s10 = (186 * 3600 <= t_seconds) & (t_seconds < 186 * 3600 + 30 * 60)
    net_sent[s10] *= 5.0
    disk_read[s10] *= 3.0

    # Format sample payloads
    records = []
    for i in range(n_samples):
        if is_missing[i]:
            continue
        ts_iso = (base_time + datetime.timedelta(seconds=int(t_seconds[i]))).isoformat()
        metrics = {
            "cpu.percent_total": float(round(cpu[i], 2)),
            "conn.established": float(round(conn_estab[i], 1)),
            "conn.syn_sent": float(round(conn_syn[i], 1)),
            "conn.unique_remote_hosts": float(round(conn_hosts[i], 1)),
            "net.bytes_sent_delta": float(round(net_sent[i], 1)),
            "net.bytes_recv_delta": float(round(net_recv[i], 1)),
            "diskio.write_bytes_delta": float(round(disk_write[i], 1)),
            "diskio.read_bytes_delta": float(round(disk_read[i], 1)),
            "mem.percent": 45.0,
            "proc.running": 4.0,
        }
        records.append({
            "device_id": device_id,
            "ts": ts_iso,
            "interval_s": float(interval_s),
            "metrics": metrics
        })

    metadata = {
        "device_id": device_id,
        "base_time": base_time.isoformat(),
        "n_samples": len(records),
        "scenarios": SCENARIO_WINDOWS,
    }

    return records, metadata
