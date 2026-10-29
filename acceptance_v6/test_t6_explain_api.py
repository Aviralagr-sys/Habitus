"""
acceptance_v6/test_t6_explain_api.py — Tests for T6 "Why Was This Flagged?" explain steps and API.

Verifies:
  - T6.1: alerts.explain(result_or_alert) returns 5 ordered cascade steps:
    user activity -> your apps -> windows/software -> network -> verdict.
  - Outcomes are strictly in {ruled_out, not_ruled_out, could_not_check}.
  - Missing sources become "could_not_check" naming the missing source (e.g. os_events).
  - k>=2 persistence wording for unexplained_threat.
  - One test per verdict.
"""

from __future__ import annotations

import json
import pytest

from telemetry.alerts import explain


def test_t6_1_explain_step_ordering_and_outcomes():
    """
    T6.1: explain() returns an ordered list of 5 cascade steps:
    user activity -> your apps -> windows/software -> network -> verdict.
    Outcomes are strictly ruled_out, not_ruled_out, or could_not_check.
    """
    sample_result = {
        "verdict": "unexplained_threat",
        "tier": "critical",
        "persistence_k": 2,
        "evidence": {
            "step1_user": {"checked": True, "explained": False},
            "step2_app": {"checked": True, "explained": False},
            "step3_os": {"checked": True, "explained": False},
            "step4_network": {"checked": True, "suspicious_findings": ["beacon to 198.51.100.99:4444"]},
        },
    }

    steps = explain(sample_result)
    assert len(steps) == 5

    expected_step_names = [
        "user activity",
        "your apps",
        "windows/software",
        "network",
        "verdict",
    ]
    assert [s["step"] for s in steps] == expected_step_names

    valid_outcomes = {"ruled_out", "not_ruled_out", "could_not_check"}
    for s in steps:
        assert s["outcome"] in valid_outcomes
        assert isinstance(s["reason"], str) and len(s["reason"]) > 5


def test_t6_1_explain_persistence_wording_k_gte_2():
    """
    T6.1: k>=2 persistence wording for persistent unexplained threats.
    """
    res_k2 = {
        "verdict": "unexplained_threat",
        "tier": "critical",
        "persistence_k": 3,
        "evidence": {
            "step1_user": {"checked": True, "explained": False},
            "step2_app": {"checked": True, "explained": False},
            "step3_os": {"checked": True, "explained": False},
            "step4_network": {"checked": True, "suspicious_findings": ["beaconing"]},
        },
    }
    steps = explain(res_k2)
    verdict_step = steps[-1]
    assert verdict_step["step"] == "verdict"
    assert verdict_step["outcome"] == "not_ruled_out"
    assert "k=3" in verdict_step["reason"] or "persisted" in verdict_step["reason"].lower()


def test_t6_1_explain_missing_sources_as_could_not_check():
    """
    T6.1: Missing sources become 'could_not_check' with the source named (e.g. os_events, connection_events)
    so a blind spot is never presented as 'ruled out'.
    """
    blind_spot_result = {
        "verdict": "insufficient_context",
        "tier": "unknown",
        "evidence": {
            "sources_missing": {"os_events": True, "connection_events": True},
            "os_missing": True,
            "conn_missing": True,
        },
    }

    steps = explain(blind_spot_result)
    by_step = {s["step"]: s for s in steps}

    # windows/software must be could_not_check and name os_events
    os_step = by_step["windows/software"]
    assert os_step["outcome"] == "could_not_check"
    assert "os_events" in os_step["reason"]

    # network must be could_not_check and name connection_events
    net_step = by_step["network"]
    assert net_step["outcome"] == "could_not_check"
    assert "connection_events" in net_step["reason"]

    # verdict must also reflect blind spot / could_not_check
    v_step = by_step["verdict"]
    assert v_step["outcome"] == "could_not_check"


import sqlite3
from acceptance_v5.test_b1_real_triage import setup_db, populate_ticks
from telemetry.triage import triage
from telemetry.alerts import severity_for


def generate_real_triage_results(tmp_path: Path) -> dict:
    results = {}

    # 1. explained_user
    db1 = setup_db(tmp_path / "case_user")
    conn1 = sqlite3.connect(str(db1))
    populate_ticks(conn1, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=5.0, is_user_active=1)
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn1.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES (?, ?, 4000, 1700000000.0, 'cargo.exe', 85.0, 450.0, 10.0, 50.0, 'hash1', 'signed', 'program_files', 'build_tool', 'cmd.exe', 1, 1)
        """, ("laptop-aviral", ts))
    conn1.commit()
    conn1.close()
    results["explained_user"] = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db1)

    # 2. explained_app
    db2 = setup_db(tmp_path / "case_app")
    conn2 = sqlite3.connect(str(db2))
    for i in range(1, 21):
        ts = f"2026-10-18T08:{i*15//60:02d}:{i*15%60:02d}Z"
        conn2.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 4000, 1700000000.0, 'worker.exe', 50.0, 50.0,
                    0.0, 0.0, 'w_hash', 'signed', 'program_files', 'worker',
                    'services.exe', 0, 0)
        """, (ts,))
    populate_ticks(conn2, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=600.0, is_user_active=0)
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn2.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 4000, 1700000000.0, 'worker.exe', 50.0, 50.0,
                    0.0, 0.0, 'w_hash', 'signed', 'program_files', 'worker',
                    'services.exe', 0, 0)
        """, (ts,))
    conn2.commit()
    conn2.close()
    results["explained_app"] = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db2)

    # 3. explained_os
    db3 = setup_db(tmp_path / "case_os")
    conn3 = sqlite3.connect(str(db3))
    populate_ticks(conn3, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=600.0, is_user_active=0)
    conn3.execute("""
        INSERT INTO os_events (device_id, ts, provider, event_id, event_name, level)
        VALUES ('laptop-aviral', '2026-10-18T10:01:00Z', 'Microsoft-Windows-Windows Defender', 1000, 'MALWAREPROTECTION_SCAN_STARTED', 'Information')
    """)
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn3.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES (?, ?, 5000, 1700000000.0, 'MsMpEng.exe', 75.0, 300.0, 50.0, 10.0, 'hash_msmpeng', 'signed', 'system', 'os_maintenance', 'services.exe', 0, 0)
        """, ("laptop-aviral", ts))
    conn3.commit()
    conn3.close()
    results["explained_os"] = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db3)

    # 4. unexplained_no_network
    db4 = setup_db(tmp_path / "case_no_net")
    conn4 = sqlite3.connect(str(db4))
    populate_ticks(conn4, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=300.0, is_user_active=0)
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn4.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES (?, ?, 2000, 1700000000.0, 'chrome.exe', 85.0, 200.0, 0.0, 0.0, 'fake_hash', 'unsigned', 'temp', 'browser', 'cmd.exe', 0, 0)
        """, ("laptop-aviral", ts))
    conn4.commit()
    conn4.close()
    results["unexplained_no_network"] = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db4)

    # 5. network_suspicious (k=1)
    db5 = setup_db(tmp_path / "case_net_susp")
    conn5 = sqlite3.connect(str(db5))
    w1_start = "2026-10-18T10:00:00Z"
    w1_end = "2026-10-18T10:05:00Z"
    cfg_sources = {"collectors_enabled": ["os_events", "connection_events"]}
    populate_ticks(conn5, "laptop-aviral", w1_start, num_ticks=20, user_idle_s=600.0, is_user_active=0)
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn5.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES (?, ?, 6666, 1700000000.0, 'bad.exe', 45.0, 100.0, 0.0, 0.0, 'malware_hash', 'unsigned', 'temp', 'other', 'unknown', 0, 0)
        """, ("laptop-aviral", ts))
        conn5.execute("""
            INSERT INTO connection_events (device_id, ts, pid, create_time, process_name, remote_ip, remote_port, proto, local_port)
            VALUES (?, ?, 6666, 1700000000.0, 'bad.exe', '198.51.100.99', 4444, 'tcp', ?)
        """, ("laptop-aviral", ts, 50000 + i))
    conn5.commit()
    conn5.close()
    results["network_suspicious"] = triage("laptop-aviral", w1_start, w1_end, ["cpu_percent"], db5, config=cfg_sources)

    # 6. unexplained_threat (k>=2)
    conn5 = sqlite3.connect(str(db5))
    w2_start = "2026-10-18T10:05:00Z"
    w2_end = "2026-10-18T10:10:00Z"
    for i in range(1, 21):
        ts = f"2026-10-18T10:{5 + i*15//60:02d}:{i*15%60:02d}Z"
        conn5.execute("""
            INSERT INTO context_samples (device_id, ts, foreground_pid, foreground_process, user_idle_s, is_user_active)
            VALUES (?, ?, ?, ?, ?, ?)
        """, ("laptop-aviral", ts, 6666, "bad.exe", 600.0, 0))
        conn5.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES (?, ?, 6666, 1700000000.0, 'bad.exe', 45.0, 100.0, 0.0, 0.0, 'malware_hash', 'unsigned', 'temp', 'other', 'unknown', 0, 0)
        """, ("laptop-aviral", ts))
        conn5.execute("""
            INSERT INTO connection_events (device_id, ts, pid, create_time, process_name, remote_ip, remote_port, proto, local_port)
            VALUES (?, ?, 6666, 1700000000.0, 'bad.exe', '198.51.100.99', 4444, 'tcp', ?)
        """, ("laptop-aviral", ts, 51000 + i))
    conn5.commit()
    conn5.close()
    results["unexplained_threat"] = triage("laptop-aviral", w2_start, w2_end, ["cpu_percent"], db5, config=cfg_sources)

    # 7. insufficient_context
    db7 = setup_db(tmp_path / "case_insufficient")
    results["insufficient_context"] = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db7)

    # 8. window with os_events/connection_events missing
    db8 = setup_db(tmp_path / "case_missing")
    conn8 = sqlite3.connect(str(db8))
    populate_ticks(conn8, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=5.0, is_user_active=1)
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn8.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES (?, ?, 4000, 1700000000.0, 'cargo.exe', 85.0, 450.0, 10.0, 50.0, 'hash1', 'signed', 'program_files', 'build_tool', 'cmd.exe', 1, 1)
        """, ("laptop-aviral", ts))
    conn8.commit()
    conn8.close()
    cfg_missing = {"missing_sources": ["os_events", "connection_events"]}
    results["missing_sources"] = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db8, config=cfg_missing)

    return results


def test_c4_real_triage_keys_exist_in_real_output(tmp_path):
    """
    C4: Lists the real keys explain() relies on and asserts each exists in real triage output.
    """
    results = generate_real_triage_results(tmp_path)

    # Check that real triage outputs match expected verdicts
    assert results["explained_user"]["verdict"] == "explained_user"
    assert results["explained_app"]["verdict"] == "explained_app"
    assert results["explained_os"]["verdict"] == "explained_os"
    assert results["unexplained_no_network"]["verdict"] == "unexplained_no_network"
    assert results["network_suspicious"]["verdict"] == "network_suspicious"
    assert results["unexplained_threat"]["verdict"] == "unexplained_threat"
    assert results["unexplained_threat"]["persistence_k"] >= 2
    assert results["insufficient_context"]["verdict"] == "insufficient_context"

    # Keys explain() relies on:
    relied_keys = [
        ("evidence", "network_analysis", "missing_sources"),
        ("evidence", "os_maintenance", "missing_sources"),
        ("evidence", "user_activity"),
        ("evidence", "app_behaviour"),
    ]

    for item_name, res in results.items():
        if res["verdict"] == "insufficient_context":
            continue
        ev = res.get("evidence", {})
        assert "network_analysis" in ev, f"network_analysis missing in {item_name}"
        assert "missing_sources" in ev["network_analysis"], f"missing_sources missing in network_analysis in {item_name}"
        assert "os_maintenance" in ev, f"os_maintenance missing in {item_name}"
        assert "missing_sources" in ev["os_maintenance"], f"missing_sources missing in os_maintenance in {item_name}"
        assert "user_activity" in ev, f"user_activity missing in {item_name}"
        assert "app_behaviour" in ev, f"app_behaviour missing in {item_name}"


def test_c4_explain_on_real_triage_output(tmp_path):
    """
    C4: The verdict matrix tests must use REAL triage() output, not hand-built dicts.
    A missing source must yield could_not_check naming it, asserted on real output.
    """
    results = generate_real_triage_results(tmp_path)

    for v_name, real_res in results.items():
        steps = explain(real_res)
        assert len(steps) == 5, f"Expected 5 steps for {v_name}, got {len(steps)}"
        for s in steps:
            assert s["outcome"] in ("ruled_out", "not_ruled_out", "could_not_check")
            assert len(s["reason"]) > 5

    # Missing sources window: assert os_events and connection_events yield could_not_check naming them
    missing_steps = explain(results["missing_sources"])
    by_step = {s["step"]: s for s in missing_steps}

    assert by_step["windows/software"]["outcome"] == "could_not_check"
    assert "os_events" in by_step["windows/software"]["reason"]

    assert by_step["network"]["outcome"] == "could_not_check"
    assert "connection_events" in by_step["network"]["reason"]

    # Explained user: user activity step is not_ruled_out, verdict is ruled_out
    u_steps = {s["step"]: s for s in explain(results["explained_user"])}
    assert u_steps["user activity"]["outcome"] == "not_ruled_out"
    assert u_steps["verdict"]["outcome"] == "ruled_out"

    # Explained app: your apps step is not_ruled_out, verdict is ruled_out
    a_steps = {s["step"]: s for s in explain(results["explained_app"])}
    assert a_steps["your apps"]["outcome"] == "not_ruled_out"
    assert a_steps["verdict"]["outcome"] == "ruled_out"

    # Explained os: windows/software step is not_ruled_out, verdict is ruled_out
    o_steps = {s["step"]: s for s in explain(results["explained_os"])}
    assert o_steps["windows/software"]["outcome"] == "not_ruled_out"
    assert o_steps["verdict"]["outcome"] == "ruled_out"

    # Unexplained threat: k>=2 in reason
    t_steps = {s["step"]: s for s in explain(results["unexplained_threat"])}
    assert t_steps["verdict"]["outcome"] == "not_ruled_out"
    assert "k=2" in t_steps["verdict"]["reason"] or "persisted" in t_steps["verdict"]["reason"].lower()


def test_c4_policy_explained_investigate_persistence_k():
    """
    C4: Policy: explained_* with tier 'investigate' and persistence k>=2 -> severity medium, notify True.
    Test k=1 (low, no notify) and k=2 (medium, notify).
    """
    # k=1: low, no notify
    res_k1 = {
        "verdict": "explained_user",
        "tier": "investigate",
        "persistence_k": 1,
    }
    sev1, notify1 = severity_for(res_k1)
    assert sev1 == "low", f"Expected severity 'low' for k=1, got {sev1}"
    assert notify1 is False, f"Expected notify False for k=1, got {notify1}"

    # k=2: medium, notify True
    res_k2 = {
        "verdict": "explained_user",
        "tier": "investigate",
        "persistence_k": 2,
    }
    sev2, notify2 = severity_for(res_k2)
    assert sev2 == "medium", f"Expected severity 'medium' for k>=2, got {sev2}"
    assert notify2 is True, f"Expected notify True for k>=2, got {notify2}"

    # App k=2: medium, notify True
    res_app_k2 = {
        "verdict": "explained_app",
        "tier": "investigate",
        "persistence_k": 3,
    }
    sev_app, notify_app = severity_for(res_app_k2)
    assert sev_app == "medium"
    assert notify_app is True


# ==============================================================================
# T6.2: Triage API and Security Tests
# ==============================================================================

def test_t6_2_triage_api_endpoints_and_security(tmp_path):
    """
    T6.2: FastAPI APIRouter endpoints:
      - GET /api/alerts (filters: device, severity, since)
      - GET /api/alerts/{id} (alert + explain steps)
      - GET /api/triage/health
      - GET /triage static HTML page
    Security:
      (1) HTML page source contains NO innerHTML, outerHTML, insertAdjacentHTML, document.write;
      (2) Alert with <script>alert(1)</script> round-trips as JSON unchanged;
      (3) 401 without API key;
      (4) API never returns cmdline, url, window_title fields.
    """
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from telemetry.alerts import AlertStore
    from telemetry.triage_api import create_triage_router, HTML_PANEL

    ctx_db = tmp_path / "telemetry_context.db"
    store = AlertStore(db_path=ctx_db)

    # 1. Security Check 1: HTML source contains no DOM sinks
    forbidden_sinks = ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"]
    for sink in forbidden_sinks:
        assert sink not in HTML_PANEL, f"Forbidden sink '{sink}' detected in /triage HTML panel!"

    # 2. Add an alert with XSS payload in process name and verify storage
    xss_proc = "<script>alert(1)</script>"
    alert_raw = store.record_alert(
        device_id="xss-dev",
        triage_result={
            "verdict": "unexplained_threat",
            "tier": "critical",
            "suspicious_processes": [xss_proc],
            "evidence": {"raw": "clean"},
        },
        ts="2026-10-19T05:00:00Z",
    )
    assert alert_raw is not None
    alert_id = alert_raw["id"]

    # Set up test app with triage router
    api_key = "test-secret-key-42"
    router = create_triage_router(api_key=api_key, context_db_path=ctx_db, store=store)
    app = FastAPI()
    app.include_router(router)
    client = TestClient(app)

    # 3. Security Check 3: 401 without API key
    res_no_auth = client.get("/api/alerts")
    assert res_no_auth.status_code == 401

    res_no_auth_id = client.get(f"/api/alerts/{alert_id}")
    assert res_no_auth_id.status_code == 401

    res_no_auth_health = client.get("/api/triage/health")
    assert res_no_auth_health.status_code == 401

    # 4. Security Check 2: XSS process name round-trips as JSON unchanged
    headers = {"x-api-key": api_key}
    res_alert = client.get(f"/api/alerts/{alert_id}", headers=headers)
    assert res_alert.status_code == 200
    alert_data = res_alert.json()
    assert xss_proc in alert_data["dedupe_key"] or xss_proc in alert_data["evidence_json"]
    assert "explain_steps" in alert_data
    assert len(alert_data["explain_steps"]) == 5

    # 5. Security Check 4: Prohibited fields (cmdline, url, window_title) are never returned
    prohibited_fields = ["cmdline", "command_line", "url", "window_title"]
    for field in prohibited_fields:
        assert field not in alert_data, f"Prohibited field '{field}' leaked in alert API response!"

    # 6. Test GET /api/alerts filters
    res_list = client.get("/api/alerts?device=xss-dev&severity=high", headers=headers)
    assert res_list.status_code == 200
    items = res_list.json()
    assert len(items) == 1
    assert items[0]["id"] == alert_id

    # 7. Test GET /api/triage/health
    res_health = client.get("/api/triage/health", headers=headers)
    assert res_health.status_code == 200
    health_data = res_health.json()
    assert "alert_counts_by_severity" in health_data
    assert health_data["alert_counts_by_severity"].get("high") == 1

    # 8. Test GET /triage static HTML page
    res_html = client.get("/triage")
    assert res_html.status_code == 200
    assert "text/html" in res_html.headers.get("content-type", "")
    assert "<!DOCTYPE html>" in res_html.text
    # Ensure API key is NOT hardcoded in the HTML source
    assert api_key not in res_html.text


# ==============================================================================
# T6.3: Server Mounting and Ingest Atomicity Preservation
# ==============================================================================

def test_t6_3_server_app_routes_triage_api_and_preserves_ingest_atomicity(tmp_path):
    """
    T6.3: In create_app, mount the router from triage_api in a guarded way.
    Test with TestClient:
      - GET /api/alerts is routed and authenticated.
      - GET /triage is routed.
      - /api/context/ingest atomicity (valid first row + bad-ts second row returns 422
        and stores zero rows in every context table) is preserved.
    """
    import sqlite3
    from fastapi.testclient import TestClient
    from telemetry.server import create_app

    server_key = "server-secret-key-99"
    app = create_app(data_dir=tmp_path, api_key=server_key)
    client = TestClient(app)

    # 1. Verify GET /api/alerts is routed and returns 200 with auth
    res_alerts = client.get("/api/alerts", headers={"x-api-key": server_key})
    assert res_alerts.status_code == 200, f"Expected 200 on /api/alerts, got {res_alerts.status_code}"

    # 2. Verify GET /triage is routed
    res_triage = client.get("/triage")
    assert res_triage.status_code == 200
    assert "text/html" in res_triage.headers.get("content-type", "")

    # 3. Verify /api/context/ingest atomicity: valid first row + bad-ts second row -> 422 and 0 rows stored
    bad_payload = {
        "device_id": "test-atomicity-dev",
        "ts": "2026-10-19T06:00:00Z",
        "process_samples": [
            {
                "pid": 1111,
                "ts": "2026-10-19T06:00:00Z",
                "name": "good.exe",
                "exe_class": "program_files",
            },
            {
                "pid": 2222,
                "ts": "invalid-unparseable-timestamp",
                "name": "bad.exe",
                "exe_class": "program_files",
            },
        ],
    }

    res_ingest = client.post(
        "/api/context/ingest",
        json=bad_payload,
        headers={"x-api-key": server_key},
    )
    assert res_ingest.status_code == 422, f"Expected 422 for bad timestamp, got {res_ingest.status_code}"

    # Verify zero rows in database
    ctx_db = tmp_path / "telemetry_context.db"
    if ctx_db.exists():
        with sqlite3.connect(str(ctx_db)) as conn:
            cnt = conn.execute("SELECT COUNT(*) FROM process_samples WHERE device_id='test-atomicity-dev'").fetchone()[0]
            assert cnt == 0, f"Atomicity violation: {cnt} rows stored after 422 failure!"


def test_c6_alerts_limit_capped(tmp_path: Path):
    """
    C6: /api/alerts limit capped at 1..500.
    - limit <= 0 clamped to 1
    - limit > 500 clamped to 500
    - list_alerts directly also caps limit at 1..500
    """
    import sqlite3
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from telemetry.alerts import AlertStore
    from telemetry.triage_api import create_triage_router

    db_path = tmp_path / "alerts_limit_test.db"
    store = AlertStore(db_path=db_path)

    # Insert 550 dummy alerts into database
    with sqlite3.connect(str(db_path)) as conn:
        for i in range(550):
            conn.execute(
                """
                INSERT INTO alerts (device_id, dedupe_key, verdict, severity, first_seen, last_seen, count, evidence_json)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (f"dev-{i}", f"key-{i}", "unexplained_threat", "high", "2026-10-19T01:00:00Z", "2026-10-19T01:00:00Z", "{}"),
            )
        conn.commit()

    api_key = "limit-test-key"
    router = create_triage_router(api_key=api_key, context_db_path=db_path, store=store)
    app = FastAPI()
    app.include_router(router)
    client = TestClient(app)
    headers = {"x-api-key": api_key}

    # Query with limit=0 -> capped to 1
    res_zero = client.get("/api/alerts?limit=0", headers=headers)
    assert res_zero.status_code == 200
    assert len(res_zero.json()) == 1, f"Expected 1 alert capped from limit=0, got {len(res_zero.json())}"

    # Query with limit=-10 -> capped to 1
    res_neg = client.get("/api/alerts?limit=-10", headers=headers)
    assert res_neg.status_code == 200
    assert len(res_neg.json()) == 1, f"Expected 1 alert capped from limit=-10, got {len(res_neg.json())}"

    # Query with limit=1000 -> capped to 500
    res_thousand = client.get("/api/alerts?limit=1000", headers=headers)
    assert res_thousand.status_code == 200
    assert len(res_thousand.json()) == 500, f"Expected 500 alerts capped from limit=1000, got {len(res_thousand.json())}"

    # Also verify AlertStore.list_alerts directly
    assert len(store.list_alerts(limit=0)) == 1
    assert len(store.list_alerts(limit=1000)) == 500


def test_c6_health_endpoint_per_device_metrics(tmp_path: Path):
    """
    C6: Health endpoint: rename field to last_alert_per_device and add real
    last_triaged_window_per_device from triage_results (max window_end per device).
    """
    import sqlite3
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from telemetry.alerts import AlertStore
    from telemetry.triage_api import create_triage_router

    db_path = tmp_path / "health_test.db"
    store = AlertStore(db_path=db_path)

    # Initialize triage_results table
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS triage_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT NOT NULL,
                window_start TEXT NOT NULL,
                window_end TEXT NOT NULL,
                verdict TEXT NOT NULL
            )
        """)
        # Insert triage results with distinct window_end timestamps
        conn.execute(
            "INSERT INTO triage_results (device_id, window_start, window_end, verdict) VALUES (?, ?, ?, ?)",
            ("host-1", "2026-10-19T01:00:00Z", "2026-10-19T01:05:00Z", "explained_routine"),
        )
        conn.execute(
            "INSERT INTO triage_results (device_id, window_start, window_end, verdict) VALUES (?, ?, ?, ?)",
            ("host-1", "2026-10-19T01:05:00Z", "2026-10-19T01:10:00Z", "explained_routine"),
        )
        conn.execute(
            "INSERT INTO triage_results (device_id, window_start, window_end, verdict) VALUES (?, ?, ?, ?)",
            ("host-2", "2026-10-19T02:00:00Z", "2026-10-19T02:15:00Z", "insufficient_context"),
        )
        conn.commit()

    # Record an alert in store for host-1 with different timestamp
    store.record_alert(
        device_id="host-1",
        triage_result={"verdict": "unexplained_threat", "tier": "critical", "evidence": {}},
        ts="2026-10-19T01:02:00Z",
    )

    # Check AlertStore.get_health()
    health = store.get_health()
    assert "last_alert_per_device" in health, "Health must include 'last_alert_per_device'"
    assert health["last_alert_per_device"].get("host-1") == "2026-10-19T01:02:00Z"

    assert "last_triaged_window_per_device" in health, "Health must include 'last_triaged_window_per_device'"
    assert health["last_triaged_window_per_device"].get("host-1") == "2026-10-19T01:10:00Z"
    assert health["last_triaged_window_per_device"].get("host-2") == "2026-10-19T02:15:00Z"

    # Also test via HTTP API endpoint
    api_key = "health-test-key"
    router = create_triage_router(api_key=api_key, context_db_path=db_path, store=store)
    app = FastAPI()
    app.include_router(router)
    client = TestClient(app)

    res = client.get("/api/triage/health", headers={"x-api-key": api_key})
    assert res.status_code == 200
    api_health = res.json()
    assert api_health["last_alert_per_device"]["host-1"] == "2026-10-19T01:02:00Z"
    assert api_health["last_triaged_window_per_device"]["host-1"] == "2026-10-19T01:10:00Z"
    assert api_health["last_triaged_window_per_device"]["host-2"] == "2026-10-19T02:15:00Z"


def test_d4_explain_stored_alerts_equals_original_step_by_step(tmp_path: Path):
    """
    D4: Every real triage result goes through record_alert, then list_alerts
    and get_alert, and explain(stored) equals explain(original) step by step,
    including could_not_check in the missing-sources case.
    """
    from acceptance_v6.test_t6_explain_api import generate_real_triage_results
    from telemetry.alerts import AlertStore, explain

    results = generate_real_triage_results(tmp_path)
    store = AlertStore(db_path=tmp_path / "alerts_d4.db")

    assert len(results) >= 8

    for idx, (case_name, triage_res) in enumerate(results.items()):
        dev_id = f"dev-d4-{idx}-{case_name}"
        stored = store.record_alert(
            device_id=dev_id,
            triage_result=triage_res,
            ts="2026-10-18T10:05:00Z",
        )
        verdict = triage_res.get("verdict", "")
        is_non_alertable = verdict.startswith("explained_") or verdict == "insufficient_context"

        if is_non_alertable:
            # Non-alertable verdicts: store NO row, explain(original) still has 5 steps
            assert stored is None, f"record_alert must return None for non-alertable verdict {case_name}"
            listed_rows = store.list_alerts(device_id=dev_id)
            assert len(listed_rows) == 0, f"list_alerts must return NO row for non-alertable verdict {case_name}"

            orig_explain = explain(triage_res)
            assert len(orig_explain) == 5, f"explain(original) must have 5 steps for {case_name}"
        else:
            # Alertable verdicts: store a row and explain(stored) equals explain(original)
            assert stored is not None, f"record_alert must store a row for alertable verdict {case_name}"
            listed_rows = store.list_alerts(device_id=dev_id)
            assert len(listed_rows) == 1, f"list_alerts must return stored alert for {case_name}"
            listed = listed_rows[0]

            fetched = store.get_alert(listed["id"])
            assert fetched is not None, f"get_alert must find alert id {listed['id']} for {case_name}"

            orig_explain = explain(triage_res)
            listed_explain = explain(listed)
            fetched_explain = explain(fetched)

            assert listed_explain == orig_explain, (
                f"explain(listed) != explain(original) for {case_name}:\n"
                f"Original: {orig_explain}\n"
                f"Listed:   {listed_explain}"
            )
            assert fetched_explain == orig_explain, (
                f"explain(fetched) != explain(original) for {case_name}:\n"
                f"Original: {orig_explain}\n"
                f"Fetched:  {fetched_explain}"
            )

            if case_name == "missing_sources":
                by_step = {s["step"]: s for s in listed_explain}
                assert by_step["windows/software"]["outcome"] == "could_not_check"
                assert "os_events" in by_step["windows/software"]["reason"]
                assert by_step["network"]["outcome"] == "could_not_check"
                assert "connection_events" in by_step["network"]["reason"]


def test_e2_api_alerts_never_lists_severity_none_row(tmp_path: Path):
    """
    E2: Test that /api/alerts never lists a severity 'none' row,
    and non-alertable verdicts never enter the alerts table.
    """
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from acceptance_v6.test_t6_explain_api import generate_real_triage_results
    from telemetry.alerts import AlertStore
    from telemetry.triage_api import create_triage_router

    db_path = tmp_path / "server_e2.db"
    store = AlertStore(db_path=db_path)

    results = generate_real_triage_results(tmp_path)
    for idx, (case_name, triage_res) in enumerate(results.items()):
        store.record_alert(
            device_id=f"dev-e2-{idx}",
            triage_result=triage_res,
            ts="2026-10-18T10:05:00Z",
        )

    router = create_triage_router(store=store, auth_dep=lambda: None)
    app = FastAPI()
    app.include_router(router)
    client = TestClient(app)

    resp = client.get("/api/alerts")
    assert resp.status_code == 200
    alerts = resp.json()

    # Ensure at least some alertable alerts are present
    assert len(alerts) > 0, "Expected alertable alerts to be listed"

    for alert in alerts:
        assert alert.get("severity") != "none", f"Alert {alert} must not have severity 'none'"
        assert not str(alert.get("verdict", "")).startswith("explained_"), f"Nominal verdict in alerts: {alert}"
        assert alert.get("verdict") != "insufficient_context", f"insufficient_context in alerts: {alert}"


def test_e4_explain_deduplicates_repeated_network_findings_and_caps_400_chars():
    """
    E4: De-duplicate repeated identical suspicious findings in the network step reason:
    unique entries in first-seen order, with '(xN)' for counts, and cap the reason at 400 characters.
    Test with 20 identical findings.
    """
    from telemetry.alerts import explain

    # 1. Test with 20 identical findings
    repeated_finding = "suspicious socket: remote=203.0.113.50:4444 (beacon)"
    res_20 = {
        "verdict": "network_suspicious",
        "tier": "alert",
        "evidence": {
            "network_analysis": {
                "checked": True,
                "suspicious_network_findings": [repeated_finding] * 20,
                "missing_sources": [],
            }
        },
    }
    steps_20 = explain(res_20)
    net_step_20 = [s for s in steps_20 if s["step"] == "network"][0]

    assert "(x20)" in net_step_20["reason"], f"Expected '(x20)' in network reason, got: {net_step_20['reason']}"
    assert net_step_20["reason"].count(repeated_finding) == 1, (
        f"Repeated finding must only appear once formatted with count: {net_step_20['reason']}"
    )
    assert len(net_step_20["reason"]) <= 400, f"Reason length must be <= 400, got {len(net_step_20['reason'])}"

    # 2. Test first-seen order preservation with mixed counts
    mixed_findings = [
        "finding Alpha",
        "finding Beta",
        "finding Alpha",
        "finding Gamma",
        "finding Beta",
        "finding Alpha",
    ]
    res_mixed = {
        "verdict": "network_suspicious",
        "tier": "alert",
        "evidence": {
            "network_analysis": {
                "checked": True,
                "suspicious_network_findings": mixed_findings,
                "missing_sources": [],
            }
        },
    }
    steps_mixed = explain(res_mixed)
    net_step_mixed = [s for s in steps_mixed if s["step"] == "network"][0]
    expected_substr = "finding Alpha (x3); finding Beta (x2); finding Gamma"
    assert expected_substr in net_step_mixed["reason"], (
        f"Expected first-seen order with counts, got: {net_step_mixed['reason']}"
    )

    # 3. Test cap at 400 characters on very long list of unique findings
    long_findings = [f"unique_suspicious_socket_destination_{i}.example.com:443_extra_payload_data" for i in range(30)]
    res_long = {
        "verdict": "network_suspicious",
        "tier": "alert",
        "evidence": {
            "network_analysis": {
                "checked": True,
                "suspicious_network_findings": long_findings,
                "missing_sources": [],
            }
        },
    }
    steps_long = explain(res_long)
    net_step_long = [s for s in steps_long if s["step"] == "network"][0]
    assert len(net_step_long["reason"]) <= 400, (
        f"Reason must be capped at 400 characters, got length {len(net_step_long['reason'])}"
    )




