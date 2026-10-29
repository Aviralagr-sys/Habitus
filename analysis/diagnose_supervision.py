import sqlite3
import sys, os
from datetime import datetime, timezone
sys.path.insert(0, os.path.abspath("."))
sys.path.insert(0, os.path.abspath("src"))


def analyze_db():
    conn = sqlite3.connect('file:server_data/telemetry.db?mode=ro', uri=True)
    c = conn.cursor()

    total, min_ts, max_ts = c.execute('SELECT COUNT(*), MIN(ts), MAX(ts) FROM samples').fetchone()
    print(f'Total samples: {total}')
    print(f'Time range: {min_ts} -> {max_ts}')

    print('\n--- Hourly sample counts ---')
    rows = c.execute("""
        SELECT strftime('%Y-%m-%d %H', ts) as h, COUNT(*) as cnt 
        FROM samples 
        GROUP BY h 
        ORDER BY h
    """).fetchall()
    for h, cnt in rows:
        print(f'{h}:00 UTC -> {cnt} samples ({cnt/4:.1f} mins active)')

    print('\n--- Gaps > 60s ---')
    # Fetch all timestamps ordered
    ts_list = [r[0] for r in c.execute('SELECT ts FROM samples ORDER BY ts').fetchall()]
    gaps = []
    for i in range(1, len(ts_list)):
        t_prev = datetime.fromisoformat(ts_list[i-1])
        t_curr = datetime.fromisoformat(ts_list[i])
        delta_sec = (t_curr - t_prev).total_seconds()
        if delta_sec > 60:
            gaps.append((ts_list[i-1], ts_list[i], delta_sec))

    gaps.sort(key=lambda x: x[2], reverse=True)
    print(f'Total gaps > 60s: {len(gaps)}')
    for prev_ts, curr_ts, sec in gaps:
        print(f'Gap: {prev_ts} -> {curr_ts} ({sec:.0f}s / {sec/60:.2f}m)')

    print('\n--- Samples around 14:00 on 2026-10-15 ---')
    sample_14 = c.execute("SELECT ts, interval_s FROM samples WHERE ts BETWEEN '2026-10-15T14:00:00' AND '2026-10-15T14:05:00' ORDER BY ts").fetchall()
    for s in sample_14[:15]:
        print(s)

    conn.close()

def analyze_bins():
    import pandas as pd
    from telemetry.export import load_wide, resample
    from analysis.extract import identify_and_interpolate_gaps
    from analysis.baseline_sarima import get_pipeline_state_from_valid_bins

    df_wide = load_wide('file:server_data/telemetry.db?mode=ro')
    df_res = resample(df_wide, '5min')
    laptop = df_res[df_res['device_id'] == 'laptop-aviral'].copy()
    clean_df, gaps = identify_and_interpolate_gaps(laptop, freq_min=5, max_gap_min=15)

    total_bins = len(clean_df)
    raw_bins = int((clean_df['n_samples'] > 0).sum())
    interp_bins = int(clean_df['is_interpolated'].sum())
    empty_bins = int((clean_df['n_samples'] == 0).sum() - interp_bins)
    valid_bins = raw_bins + interp_bins

    state_info = get_pipeline_state_from_valid_bins(valid_bins)

    print('\n=== BINS AND PIPELINE STATE ANALYSIS ===')
    print(f'Total calendar 5-min bins: {total_bins} ({total_bins * 5 / 60:.2f} hours calendar span)')
    print(f'Raw bins with samples: {raw_bins}')
    print(f'Interpolated short-gap bins: {interp_bins}')
    print(f'Retained gap empty bins: {empty_bins}')
    print(f'Valid bins (raw + interpolated): {valid_bins}')
    print(f'Current Pipeline State: {state_info["state"]}')
    print(f'Hours until next state: {state_info["hours_until_next_state"]:.2f} hours')
    print(f'Detected Gaps count: {len(gaps)}')
    for g in gaps:
        print(f'  - Gap: {g["gap_start"]} to {g["gap_end"]} ({g["num_bins"]} bins, {g["duration_min"]}m, {g["action"]})')

def audit_processes():
    import psutil
    print('\n=== PROCESS AUDIT ===')
    for p in psutil.process_iter(['pid', 'ppid', 'name', 'create_time', 'cmdline']):
        try:
            cmd = ' '.join(p.info['cmdline'] or [])
            name = (p.info['name'] or '').lower()
            if ('python' in name or 'powershell' in name) and any(k in cmd.lower() for k in ['agent', 'server', 'watchdog', 'telemetry']):
                ctime = datetime.fromtimestamp(p.info['create_time'], timezone.utc).isoformat()
                print(f"PID={p.info['pid']}, PPID={p.info['ppid']}, Created={ctime}, Name={p.info['name']}")
                print(f"   Cmd: {cmd[:140]}")
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

if __name__ == '__main__':
    analyze_db()
    analyze_bins()
    audit_processes()



