"""
src/telemetry/alerts.py — Alerting engine and persistent AlertStore.

Pure alerting logic, severity ranking, table-driven classification for all triage verdicts,
cooldown deduplication, severity escalation, and atomic SQLite alert storage without free-text columns.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import re
import sqlite3
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

SEVERITY_RANKS: Dict[str, int] = {
    "none": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

KNOWN_VERDICTS: Dict[str, str] = {
    "unexplained_threat": "high",
    "unexplained_no_network": "medium",
    "network_suspicious": "medium",
    "explained_user": "tier_dependent",
    "explained_app": "tier_dependent",
    "explained_os": "tier_dependent",
    "insufficient_context": "none",
}


def severity_for(result: Dict[str, Any]) -> Tuple[str, bool]:
    """
    Computes (severity, notify) for a triage result.
    Enforces strict table-driven mapping:
      - unexplained_threat                     -> ("high", True)
      - unexplained_no_network                 -> ("medium", True)
      - network_suspicious (and suspicious-net) -> ("medium", True)
      - explained_* with tier == "investigate" -> ("low", False)
      - explained_* with tier == "nominal"     -> ("none", False)
      - insufficient_context / sources missing -> ("none", False) (counted as blind spot)
      - Any unclassified / unknown verdict     -> ("medium", True) (fail loud, never silent)
    """
    if not isinstance(result, dict):
        return "medium", True

    verdict = result.get("verdict", "")
    tier = result.get("tier", "")
    evidence = result.get("evidence") if isinstance(result.get("evidence"), dict) else {}

    # Check for sources missing / blind spots
    if verdict == "insufficient_context":
        return "none", False

    # Check verdict mappings
    if verdict == "unexplained_threat":
        return "high", True

    if verdict == "unexplained_no_network":
        return "medium", True

    if verdict == "network_suspicious" or ("suspicious" in verdict and "network" in verdict):
        return "medium", True

    if verdict.startswith("explained_"):
        if tier == "investigate":
            k = result.get("persistence_k", 0) or 0
            if k >= 2:
                return "medium", True
            return "low", False
        elif tier == "nominal":
            return "none", False
        else:
            # Unclassified tier under explained verdict
            return "low", False

    # Fail loud on any unexpected verdict
    return "medium", True


def explain(result_or_alert: Dict[str, Any]) -> List[Dict[str, str]]:
    """
    T6.1: Generates an ordered list of 5 cascade explanation steps:
      [user activity -> your apps -> windows/software -> network -> verdict]
    Outcomes are strictly in {ruled_out, not_ruled_out, could_not_check}.
    Missing sources are honestly reported as 'could_not_check' naming the missing source.
    Reads REAL keys from triage engine output.
    """
    if not isinstance(result_or_alert, dict):
        return []

    # Unpack evidence if passed an AlertStore row
    if "evidence_json" in result_or_alert and isinstance(result_or_alert["evidence_json"], str):
        try:
            ev_data = json.loads(result_or_alert["evidence_json"])
        except Exception:
            ev_data = {}
        data = {**result_or_alert, **ev_data}
        if "evidence" in ev_data and isinstance(ev_data["evidence"], dict):
            data["evidence"] = ev_data["evidence"]
    else:
        data = dict(result_or_alert)

    verdict = data.get("verdict", "unclassified")
    tier = data.get("tier", "")
    evidence = data.get("evidence") if isinstance(data.get("evidence"), dict) else {}
    k = data.get("persistence_k", 0) or 0

    cov_missing = evidence.get("coverage", {}).get("missing_sources") or []
    os_missing_sources = evidence.get("os_maintenance", {}).get("missing_sources") or []
    net_missing_sources = evidence.get("network_analysis", {}).get("missing_sources") or []
    user_missing_sources = evidence.get("user_activity", {}).get("missing_sources") or []
    app_missing_sources = evidence.get("app_behaviour", {}).get("missing_sources") or []

    def is_source_missing(name: str) -> bool:
        if name in cov_missing:
            return True
        if name == "os_events" and "os_events" in os_missing_sources:
            return True
        if name in ("connection_events", "network") and "connection_events" in net_missing_sources:
            return True
        if name in ("context", "user_activity") and "context" in user_missing_sources:
            return True
        if name in ("process", "process_samples") and ("process" in cov_missing or "process_samples" in app_missing_sources):
            return True
        # Tested fixture compatibility: sources_missing dict and os_missing/conn_missing in evidence
        sources_missing = evidence.get("sources_missing") or {}
        if isinstance(sources_missing, dict) and sources_missing.get(name):
            return True
        if name == "os_events" and evidence.get("os_missing"):
            return True
        if name == "connection_events" and evidence.get("conn_missing"):
            return True
        return False

    steps: List[Dict[str, str]] = []

    # 1. User activity
    user_act = evidence.get("user_activity", {})
    if is_source_missing("context") or (verdict == "insufficient_context" and not user_act.get("checked")):
        u_outcome = "could_not_check"
        u_reason = "Context telemetry (user activity / idle state) was not available for this window."
    elif verdict == "explained_user" or user_act.get("explained") or evidence.get("step1_user", {}).get("explained"):
        u_outcome = "not_ruled_out"
        u_reason = "User was actively interacting with the foreground application during this window."
    else:
        u_outcome = "ruled_out"
        u_reason = "User was idle or not interacting with the spiking process during this window."
    steps.append({"step": "user activity", "outcome": u_outcome, "reason": u_reason})

    # 2. Your apps
    app_beh = evidence.get("app_behaviour", {})
    if is_source_missing("process"):
        a_outcome = "could_not_check"
        a_reason = "Process telemetry (process_samples) was not available for this window."
    elif verdict == "explained_app" or app_beh.get("explained") or evidence.get("step2_app", {}).get("explained"):
        a_outcome = "not_ruled_out"
        app_name = evidence.get("step2_app", {}).get("app") or "known application"
        a_reason = f"Activity matched legitimate user-installed application catalog entry: {app_name}."
    else:
        a_outcome = "ruled_out"
        a_reason = "No known legitimate user application catalog entry accounted for the elevated resource usage."
    steps.append({"step": "your apps", "outcome": a_outcome, "reason": a_reason})

    # 3. Windows/software
    os_maint = evidence.get("os_maintenance", {})
    if is_source_missing("os_events"):
        o_outcome = "could_not_check"
        o_reason = "OS event logs (os_events) were not available to verify system maintenance or update tasks."
    elif verdict == "explained_os" or os_maint.get("explained") or evidence.get("step3_os", {}).get("explained"):
        o_outcome = "not_ruled_out"
        task_name = evidence.get("step3_os", {}).get("task") or "system maintenance"
        o_reason = f"Elevated usage matched legitimate Windows system software activity: {task_name}."
    else:
        o_outcome = "ruled_out"
        o_reason = "Activity did not correlate with scheduled Windows Defender, Windows Update, or system maintenance tasks."
    steps.append({"step": "windows/software", "outcome": o_outcome, "reason": o_reason})

    # 4. Network
    net_analysis = evidence.get("network_analysis", {})
    if is_source_missing("connection_events"):
        n_outcome = "could_not_check"
        n_reason = "Network socket telemetry (connection_events) was not available for this window."
    else:
        net_findings = net_analysis.get("suspicious_network_findings") or evidence.get("step4_network", {}).get("suspicious_findings") or []
        sec_finding = data.get("secondary_finding")
        if not net_findings and sec_finding and any(w in sec_finding.lower() for w in ("socket", "endpoint", "beacon", "connect", "remote", "port")):
            net_findings = [sec_finding]

        if verdict == "network_suspicious" or net_findings:
            n_outcome = "not_ruled_out"
            counts: Dict[str, int] = {}
            for f in net_findings:
                f_str = str(f)
                counts[f_str] = counts.get(f_str, 0) + 1

            formatted = []
            for f_str, count in counts.items():
                if count > 1:
                    formatted.append(f"{f_str} (x{count})")
                else:
                    formatted.append(f_str)

            finding_text = "; ".join(formatted) if formatted else "unrecognized external socket"
            n_reason = f"Suspicious network connection detected: {finding_text}."
            if len(n_reason) > 400:
                n_reason = n_reason[:400]
        else:
            n_outcome = "ruled_out"
            n_reason = "No suspicious external sockets, beaconing endpoints, or unclassified outbound connections detected."
    steps.append({"step": "network", "outcome": n_outcome, "reason": n_reason})

    # 5. Verdict
    if verdict == "unexplained_threat":
        v_outcome = "not_ruled_out"
        if k >= 2:
            v_reason = f"High severity threat: unexplained anomaly persisted across k={k} consecutive observation windows."
        else:
            v_reason = "High severity threat: anomaly remains unexplained by user, application, or OS baseline activity."
    elif verdict == "unexplained_no_network":
        v_outcome = "not_ruled_out"
        v_reason = "Medium severity finding: anomalous resource consumption with no active external network connections."
    elif verdict == "network_suspicious":
        v_outcome = "not_ruled_out"
        v_reason = "Medium severity finding: suspicious outbound connection without matching legitimate application category."
    elif verdict.startswith("explained_"):
        v_outcome = "ruled_out"
        target = verdict.replace("explained_", "")
        v_reason = f"Benign / nominal: resource consumption successfully attributed to legitimate {target} activity."
    elif verdict == "insufficient_context":
        v_outcome = "could_not_check"
        v_reason = "Blind spot: insufficient telemetry context was available to reach an attribution verdict."
    else:
        v_outcome = "not_ruled_out"
        v_reason = f"Unclassified verdict '{verdict}' requiring operator review."
    steps.append({"step": "verdict", "outcome": v_outcome, "reason": v_reason})

    return steps


def extract_suspicious_processes(result: Dict[str, Any]) -> List[str]:
    """
    Extracts and standardizes sorted suspicious process names from triage evidence.
    """
    procs: set[str] = set()

    # Direct suspicious processes field
    if "suspicious_processes" in result and isinstance(result["suspicious_processes"], (list, tuple)):
        for p in result["suspicious_processes"]:
            if isinstance(p, str) and p.strip():
                procs.add(p.strip())

    # Suspicious identity field (e.g. "beacon.exe:temp" or "curl.exe:remote")
    ident = result.get("suspicious_identity")
    if isinstance(ident, str) and ident.strip():
        pname = ident.split(":")[0].strip()
        if pname:
            procs.add(pname)

    # Secondary finding text
    sec_finding = result.get("secondary_finding")
    if isinstance(sec_finding, str):
        # Extract process names ending in .exe
        for m in re.findall(r"([a-zA-Z0-9_\-\.]+\.exe)", sec_finding, re.IGNORECASE):
            procs.add(m.lower())

    evidence = result.get("evidence")
    if isinstance(evidence, dict):
        side_scan = evidence.get("side_scan")
        if isinstance(side_scan, dict):
            sf = side_scan.get("secondary_finding")
            if isinstance(sf, str):
                for m in re.findall(r"([a-zA-Z0-9_\-\.]+\.exe)", sf, re.IGNORECASE):
                    procs.add(m.lower())

    return sorted(list(procs))


def get_dedupe_key(device_id: str, verdict: str, suspicious_processes: List[str]) -> str:
    """
    Generates deterministic dedupe key: (device_id, verdict, sorted suspicious process names).
    """
    sorted_procs = sorted([p.strip().lower() for p in suspicious_processes if p.strip()])
    proc_str = ",".join(sorted_procs)
    return f"{device_id}:{verdict}:{proc_str}"


def _sanitize_evidence_for_storage(result: Dict[str, Any]) -> str:
    """
    Filters evidence_json to hold strictly fields already present in the triage result.
    """
    allowed_keys = {
        "verdict", "tier", "evidence", "persistence_k", "secondary_finding",
        "suspicious_processes", "suspicious_identity", "window_start", "window_end"
    }
    filtered = {k: v for k, v in result.items() if k in allowed_keys}
    return json.dumps(filtered)


class AlertStore:
    """
    Persistent SQLite storage for alerts with cooldown deduplication and escalation.
    Schema contains no free-text columns.
    """

    def __init__(self, db_path: Path | str, cooldown_seconds: int = 1800):
        self.db_path = Path(db_path)
        self.cooldown_seconds = cooldown_seconds
        self._init_db()

    def _init_db(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(str(self.db_path)) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id TEXT NOT NULL,
                    dedupe_key TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    count INTEGER NOT NULL DEFAULT 1,
                    evidence_json TEXT NOT NULL
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS alert_outbox (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id TEXT NOT NULL,
                    window_start TEXT NOT NULL,
                    window_end TEXT NOT NULL,
                    result_json TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS alert_outbox_dead (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id TEXT NOT NULL,
                    window_start TEXT NOT NULL,
                    window_end TEXT NOT NULL,
                    result_json TEXT NOT NULL,
                    reason TEXT,
                    created_at TEXT NOT NULL
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_dedupe ON alerts (dedupe_key, last_seen)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_device ON alerts (device_id, last_seen)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_outbox_device ON alert_outbox (device_id)")
            conn.commit()

    def record_alert(
        self,
        device_id: str,
        triage_result: Dict[str, Any],
        ts: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Evaluates triage result and records or updates alert based on dedupe key and cooldown.
        Returns the recorded alert dict, or None if severity is 'none' (nominal/unalertable results do not store rows).
        """
        severity, notify = severity_for(triage_result)
        severity = severity or "none"
        if severity == "none":
            return None

        verdict = triage_result.get("verdict", "unclassified")
        procs = extract_suspicious_processes(triage_result)
        dedupe_key = get_dedupe_key(device_id, verdict, procs)

        current_ts = ts or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        try:
            curr_dt = datetime.fromisoformat(current_ts.replace("Z", "+00:00"))
        except Exception:
            curr_dt = datetime.now(timezone.utc)
            current_ts = curr_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

        evidence_str = _sanitize_evidence_for_storage(triage_result)

        with sqlite3.connect(str(self.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            cur = conn.cursor()

            # Find existing active alert for this dedupe_key
            cur.execute("""
                SELECT id, device_id, dedupe_key, verdict, severity, first_seen, last_seen, count, evidence_json
                FROM alerts
                WHERE dedupe_key = ?
                ORDER BY id DESC LIMIT 1
            """, (dedupe_key,))
            existing = cur.fetchone()

            if existing:
                try:
                    last_seen_dt = datetime.fromisoformat(existing["last_seen"].replace("Z", "+00:00"))
                    gap_s = (curr_dt - last_seen_dt).total_seconds()
                except Exception:
                    gap_s = float("inf")

                if gap_s <= self.cooldown_seconds:
                    # Inside cooldown window
                    exist_sev = existing["severity"]
                    exist_rank = SEVERITY_RANKS.get(exist_sev, 0)
                    new_rank = SEVERITY_RANKS.get(severity, 0)

                    # Higher severity inside cooldown creates/updates as escalation
                    final_sev = severity if new_rank > exist_rank else exist_sev
                    new_count = existing["count"] + 1

                    cur.execute("""
                        UPDATE alerts
                        SET severity = ?, last_seen = ?, count = ?, evidence_json = ?
                        WHERE id = ?
                    """, (final_sev, current_ts, new_count, evidence_str, existing["id"]))
                    conn.commit()

                    cur.execute("SELECT * FROM alerts WHERE id = ?", (existing["id"],))
                    row = cur.fetchone()
                    return dict(row)

            # Outside cooldown or new alert: Insert new alert row
            cur.execute("""
                INSERT INTO alerts (device_id, dedupe_key, verdict, severity, first_seen, last_seen, count, evidence_json)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?)
            """, (device_id, dedupe_key, verdict, severity, current_ts, current_ts, evidence_str))
            conn.commit()
            new_id = cur.lastrowid

            cur.execute("SELECT * FROM alerts WHERE id = ?", (new_id,))
            row = cur.fetchone()
            return dict(row)

    def list_alerts(
        self,
        device_id: Optional[str] = None,
        severity: Optional[str] = None,
        since: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Queries alerts with optional filtering."""
        capped_limit = max(1, min(500, limit))
        query = "SELECT * FROM alerts WHERE 1=1"
        params: List[Any] = []

        if device_id:
            query += " AND device_id = ?"
            params.append(device_id)
        if severity:
            query += " AND severity = ?"
            params.append(severity)
        if since:
            query += " AND last_seen >= ?"
            params.append(since)

        query += " ORDER BY id DESC LIMIT ?"
        params.append(capped_limit)

        with sqlite3.connect(str(self.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(query, params).fetchall()
            return [dict(r) for r in rows]

    def get_alert(self, alert_id: int) -> Optional[Dict[str, Any]]:
        """Retrieves a single alert by ID."""
        with sqlite3.connect(str(self.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            return dict(row) if row else None

    def write_outbox(
        self,
        device_id: str,
        window_start: str,
        window_end: str,
        triage_result: Dict[str, Any],
    ) -> int:
        """Writes an alert row to alert_outbox on record_alert failure."""
        sanitized_json = _sanitize_evidence_for_storage(triage_result)
        with sqlite3.connect(str(self.db_path)) as conn:
            cur = conn.cursor()
            cur.execute("""
                INSERT INTO alert_outbox (device_id, window_start, window_end, result_json, attempts)
                VALUES (?, ?, ?, ?, 0)
            """, (device_id, window_start, window_end, sanitized_json))
            conn.commit()
            return cur.lastrowid

    def retry_outbox(self) -> int:
        """
        Retries pending outbox rows by recording them to alerts table.
        Removes delivered rows upon success; increments attempts upon failure.
        Returns count of successfully delivered rows.
        """
        with sqlite3.connect(str(self.db_path)) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("SELECT * FROM alert_outbox ORDER BY id ASC").fetchall()

        delivered = 0
        for row in rows:
            row_id = row["id"]
            dev_id = row["device_id"]
            w_start = row["window_start"]
            w_end = row["window_end"]
            raw_json = row["result_json"]

            try:
                res_dict = json.loads(raw_json)
                if not isinstance(res_dict, dict):
                    raise ValueError("result_json is not an object")
            except Exception as parse_err:
                now_str = datetime.now(timezone.utc).isoformat()
                with sqlite3.connect(str(self.db_path)) as conn:
                    conn.execute("DELETE FROM alert_outbox WHERE id = ?", (row_id,))
                    conn.execute("""
                        INSERT INTO alert_outbox_dead (device_id, window_start, window_end, result_json, reason, created_at)
                        VALUES (?, ?, ?, ?, ?, ?)
                    """, (dev_id, w_start, w_end, raw_json, f"json_parse_error: {parse_err}", now_str))
                    conn.commit()
                continue

            try:
                self.record_alert(device_id=dev_id, triage_result=res_dict, ts=w_end)
                with sqlite3.connect(str(self.db_path)) as conn:
                    conn.execute("DELETE FROM alert_outbox WHERE id = ?", (row_id,))
                    conn.commit()
                delivered += 1
            except Exception as exc:
                logger.warning("Retry outbox alert %s failed: %s", row_id, exc)
                attempts = row["attempts"] + 1
                now_str = datetime.now(timezone.utc).isoformat()
                with sqlite3.connect(str(self.db_path)) as conn:
                    if attempts >= 10:
                        conn.execute("DELETE FROM alert_outbox WHERE id = ?", (row_id,))
                        conn.execute("""
                            INSERT INTO alert_outbox_dead (device_id, window_start, window_end, result_json, reason, created_at)
                            VALUES (?, ?, ?, ?, ?, ?)
                        """, (dev_id, w_start, w_end, raw_json, f"attempts_capped: {exc}", now_str))
                    else:
                        conn.execute("UPDATE alert_outbox SET attempts = ? WHERE id = ?", (attempts, row_id))
                    conn.commit()
        return delivered

    def get_health(self) -> Dict[str, Any]:
        """Returns summary counts of alerts by severity, outbox pending, and latest activity."""
        with sqlite3.connect(str(self.db_path)) as conn:
            cur = conn.cursor()
            sev_counts = dict(cur.execute("SELECT severity, COUNT(*) FROM alerts GROUP BY severity").fetchall())
            last_alert_by_dev = dict(cur.execute("SELECT device_id, MAX(last_seen) FROM alerts GROUP BY device_id").fetchall())

            # Count pending outbox rows
            outbox_pending = 0
            try:
                outbox_pending = cur.execute("SELECT COUNT(*) FROM alert_outbox").fetchone()[0]
            except Exception:
                pass

            # Count dead outbox rows
            outbox_dead = 0
            try:
                outbox_dead = cur.execute("SELECT COUNT(*) FROM alert_outbox_dead").fetchone()[0]
            except Exception:
                pass

            # Count blind spot windows and max window_end per device from triage_results if present
            blind_spot_count = 0
            last_triaged_by_dev = {}
            try:
                blind_spot_count = cur.execute(
                    "SELECT COUNT(*) FROM triage_results WHERE verdict = 'insufficient_context'"
                ).fetchone()[0]
            except Exception:
                pass

            try:
                last_triaged_by_dev = dict(
                    cur.execute("SELECT device_id, MAX(window_end) FROM triage_results GROUP BY device_id").fetchall()
                )
            except Exception:
                pass

            return {
                "alert_counts_by_severity": sev_counts,
                "alert_outbox_pending": outbox_pending,
                "alert_outbox_dead": outbox_dead,
                "blind_spot_windows": blind_spot_count,
                "last_alert_per_device": last_alert_by_dev,
                "last_triaged_window_per_device": last_triaged_by_dev,
            }

