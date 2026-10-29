"""
tools/d0_explain_store_check.py — D0 evidence check script.
Imports generate_real_triage_results from acceptance_v6.test_t6_explain_api,
pushes every real triage result through AlertStore.record_alert (distinct device_id per case),
reads each back with list_alerts, and prints per case whether explain(stored_row) equals
explain(original) step by step (SAME or DIFF plus both lists).
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(REPO_ROOT))

from acceptance_v6.test_t6_explain_api import generate_real_triage_results
from telemetry.alerts import AlertStore, explain


def main():
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp_dir:
        tmp_path = Path(tmp_dir)
        results = generate_real_triage_results(tmp_path)
        store_db = tmp_path / "alerts.db"
        store = AlertStore(db_path=store_db)

        for idx, (case_name, triage_res) in enumerate(results.items()):
            dev_id = f"dev-d0-{idx}-{case_name}"
            # Push through record_alert
            store.record_alert(
                device_id=dev_id,
                triage_result=triage_res,
                ts="2026-10-18T10:05:00Z",
            )
            # Read back with list_alerts
            stored_rows = store.list_alerts(device_id=dev_id)
            if not stored_rows:
                print(f"{case_name}: NO_ROW_STORED")
                continue
            stored_row = stored_rows[0]

            orig_explain = explain(triage_res)
            stored_explain = explain(stored_row)

            if orig_explain == stored_explain:
                print(f"{case_name}: SAME")
            else:
                print(f"{case_name}: DIFF")
                print(f"  ORIGINAL: {orig_explain}")
                print(f"  STORED:   {stored_explain}")


if __name__ == "__main__":
    main()
