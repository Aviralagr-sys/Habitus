"""
src/telemetry/triage_api.py — FastAPI APIRouter and "Why Was This Flagged?" panel.

Endpoints:
  - GET /api/alerts: list alerts with device, severity, since filters.
  - GET /api/alerts/{id}: alert details with pure cascade explain() steps.
  - GET /api/triage/health: summary counts and blind spot metrics.
  - GET /triage: standalone static HTML/CSS/JS page (zero external dependencies).

Security:
  - API key is kept in client memory only (never localStorage, never hardcoded).
  - DOM rendering in HTML panel strictly uses createElement and textContent.
  - Prohibited fields (cmdline, url, window_title) are stripped from all API outputs.
"""

from __future__ import annotations

import json
from pathlib import Path
import secrets
from typing import Any, Callable, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from fastapi.responses import HTMLResponse

from telemetry.alerts import AlertStore, explain

PROHIBITED_API_FIELDS = {"cmdline", "command_line", "url", "window_title", "full_path"}


def clean_alert_for_api(alert: Dict[str, Any]) -> Dict[str, Any]:
    """Ensures prohibited privacy fields are never returned through the alert API."""
    cleaned = dict(alert)
    for field in PROHIBITED_API_FIELDS:
        cleaned.pop(field, None)

    # Sanitize evidence_json if present
    ev_str = cleaned.get("evidence_json")
    if isinstance(ev_str, str):
        try:
            ev_dict = json.loads(ev_str)
            if isinstance(ev_dict, dict):
                for f in PROHIBITED_API_FIELDS:
                    ev_dict.pop(f, None)
                cleaned["evidence_json"] = json.dumps(ev_dict)
        except Exception:
            pass
    return cleaned


HTML_PANEL = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Telemetry Platform — Triage &amp; Alerts</title>
<style>
:root {
  --bg: #0f172a;
  --surface: #1e293b;
  --surface-hover: #334155;
  --border: #334155;
  --text: #f8fafc;
  --text-muted: #94a3b8;
  --primary: #3b82f6;
  --primary-hover: #2563eb;
  --high: #ef4444;
  --medium: #f59e0b;
  --low: #10b981;
  --none: #64748b;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
  padding: 24px;
}
.header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 24px;
  padding-bottom: 16px;
  border-bottom: 1px solid var(--border);
}
.header h1 { font-size: 1.5rem; font-weight: 600; }
.auth-bar { display: flex; gap: 8px; align-items: center; }
.auth-bar input {
  background: var(--surface);
  border: 1px solid var(--border);
  color: var(--text);
  padding: 8px 12px;
  border-radius: 6px;
  font-size: 0.875rem;
}
.btn {
  background: var(--primary);
  color: #fff;
  border: none;
  padding: 8px 16px;
  border-radius: 6px;
  cursor: pointer;
  font-weight: 500;
  font-size: 0.875rem;
}
.btn:hover { background: var(--primary-hover); }
.health-strip {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 16px;
  margin-bottom: 24px;
}
.stat-card {
  background: var(--surface);
  padding: 16px;
  border-radius: 8px;
  border: 1px solid var(--border);
}
.stat-card .label { font-size: 0.75rem; color: var(--text-muted); text-transform: uppercase; }
.stat-card .val { font-size: 1.5rem; font-weight: 700; margin-top: 4px; }
.layout {
  display: grid;
  grid-template-columns: 1fr 1.2fr;
  gap: 24px;
}
@media (max-width: 900px) { .layout { grid-template-columns: 1fr; } }
.card {
  background: var(--surface);
  border-radius: 8px;
  border: 1px solid var(--border);
  overflow: hidden;
}
.card-header {
  padding: 16px;
  font-weight: 600;
  border-bottom: 1px solid var(--border);
  display: flex;
  justify-content: space-between;
  align-items: center;
}
.list-group { list-style: none; max-height: 600px; overflow-y: auto; }
.list-item {
  padding: 14px 16px;
  border-bottom: 1px solid var(--border);
  cursor: pointer;
  transition: background 0.15s ease;
}
.list-item:hover { background: var(--surface-hover); }
.list-item.active { background: rgba(59, 130, 246, 0.15); border-left: 4px solid var(--primary); }
.badge {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 9999px;
  font-size: 0.75rem;
  font-weight: 600;
  text-transform: uppercase;
}
.badge-high { background: rgba(239, 68, 68, 0.2); color: var(--high); }
.badge-medium { background: rgba(245, 158, 11, 0.2); color: var(--medium); }
.badge-low { background: rgba(16, 185, 129, 0.2); color: var(--low); }
.badge-none { background: rgba(100, 116, 139, 0.2); color: var(--none); }
.badge-ruled_out { background: rgba(16, 185, 129, 0.2); color: var(--low); }
.badge-not_ruled_out { background: rgba(239, 68, 68, 0.2); color: var(--high); }
.badge-could_not_check { background: rgba(245, 158, 11, 0.2); color: var(--medium); }
.panel-body { padding: 20px; }
.step-item {
  margin-bottom: 16px;
  padding: 12px 16px;
  background: rgba(15, 23, 42, 0.4);
  border-radius: 6px;
  border: 1px solid var(--border);
}
.step-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px; }
.step-name { font-weight: 600; text-transform: capitalize; }
.step-reason { font-size: 0.875rem; color: var(--text-muted); }
.empty-state { text-align: center; color: var(--text-muted); padding: 48px; }
</style>
</head>
<body>
<div class="header">
  <h1>Telemetry Platform — Anomaly Triage &amp; Alerts</h1>
  <div class="auth-bar">
    <input type="password" id="key-input" placeholder="Enter API Key">
    <button class="btn" id="key-btn">Authenticate</button>
  </div>
</div>

<div class="health-strip">
  <div class="stat-card">
    <div class="label">High Severity Alerts</div>
    <div class="val" id="stat-high">0</div>
  </div>
  <div class="stat-card">
    <div class="label">Medium Severity Alerts</div>
    <div class="val" id="stat-medium">0</div>
  </div>
  <div class="stat-card">
    <div class="label">Low Severity Alerts</div>
    <div class="val" id="stat-low">0</div>
  </div>
  <div class="stat-card">
    <div class="label">Blind Spot Windows</div>
    <div class="val" id="stat-blind">0</div>
  </div>
</div>

<div class="layout">
  <div class="card">
    <div class="card-header">Active Alerts</div>
    <ul class="list-group" id="alerts-list">
      <li class="empty-state">Authenticate with your API key to load alerts.</li>
    </ul>
  </div>
  <div class="card">
    <div class="card-header">Why Was This Flagged?</div>
    <div class="panel-body" id="explain-panel">
      <div class="empty-state">Select an alert from the left to view the triage explanation.</div>
    </div>
  </div>
</div>

<script>
(function() {
  let sessionApiKey = "";

  const keyInput = document.getElementById("key-input");
  const keyBtn = document.getElementById("key-btn");
  const alertsList = document.getElementById("alerts-list");
  const explainPanel = document.getElementById("explain-panel");
  const statHigh = document.getElementById("stat-high");
  const statMed = document.getElementById("stat-medium");
  const statLow = document.getElementById("stat-low");
  const statBlind = document.getElementById("stat-blind");

  keyBtn.addEventListener("click", function() {
    sessionApiKey = keyInput.value.trim();
    if (!sessionApiKey) return;
    loadHealth();
    loadAlerts();
  });

  function clearElement(el) {
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function getHeaders() {
    return { "x-api-key": sessionApiKey };
  }

  function loadHealth() {
    fetch("/api/triage/health", { headers: getHeaders() })
      .then(function(res) { return res.json(); })
      .then(function(data) {
        const counts = data.alert_counts_by_severity || {};
        statHigh.textContent = counts.high || 0;
        statMed.textContent = counts.medium || 0;
        statLow.textContent = counts.low || 0;
        statBlind.textContent = data.blind_spot_windows || 0;
      })
      .catch(function(err) {
        console.error("Failed to load health metrics", err);
      });
  }

  function loadAlerts() {
    fetch("/api/alerts?limit=50", { headers: getHeaders() })
      .then(function(res) {
        if (!res.ok) throw new Error("Unauthorized");
        return res.json();
      })
      .then(function(alerts) {
        clearElement(alertsList);
        if (!alerts || alerts.length === 0) {
          const empty = document.createElement("li");
          empty.className = "empty-state";
          empty.textContent = "No alerts found.";
          alertsList.appendChild(empty);
          return;
        }

        alerts.forEach(function(alert) {
          const li = document.createElement("li");
          li.className = "list-item";

          const topRow = document.createElement("div");
          topRow.style.display = "flex";
          topRow.style.justifyContent = "space-between";
          topRow.style.marginBottom = "4px";

          const devSpan = document.createElement("strong");
          devSpan.textContent = alert.device_id;

          const badge = document.createElement("span");
          badge.className = "badge badge-" + (alert.severity || "none");
          badge.textContent = alert.severity || "none";

          topRow.appendChild(devSpan);
          topRow.appendChild(badge);

          const bottomRow = document.createElement("div");
          bottomRow.style.fontSize = "0.875rem";
          bottomRow.style.color = "var(--text-muted)";

          const verdictText = document.createTextNode(alert.verdict + " (seen " + alert.count + "x)");
          bottomRow.appendChild(verdictText);

          li.appendChild(topRow);
          li.appendChild(bottomRow);

          li.addEventListener("click", function() {
            const allItems = alertsList.querySelectorAll(".list-item");
            allItems.forEach(function(item) { item.classList.remove("active"); });
            li.classList.add("active");
            loadExplain(alert.id);
          });

          alertsList.appendChild(li);
        });
      })
      .catch(function(err) {
        clearElement(alertsList);
        const errLi = document.createElement("li");
        errLi.className = "empty-state";
        errLi.textContent = "Authentication failed. Check your API key.";
        alertsList.appendChild(errLi);
      });
  }

  function loadExplain(alertId) {
    fetch("/api/alerts/" + alertId, { headers: getHeaders() })
      .then(function(res) { return res.json(); })
      .then(function(alertData) {
        clearElement(explainPanel);

        const titleDiv = document.createElement("div");
        titleDiv.style.marginBottom = "16px";

        const h3 = document.createElement("h3");
        h3.textContent = "Alert #" + alertData.id + " — " + alertData.verdict;

        const metaP = document.createElement("p");
        metaP.style.fontSize = "0.875rem";
        metaP.style.color = "var(--text-muted)";
        metaP.textContent = "Device: " + alertData.device_id + " | First seen: " + alertData.first_seen + " | Last seen: " + alertData.last_seen;

        titleDiv.appendChild(h3);
        titleDiv.appendChild(metaP);
        explainPanel.appendChild(titleDiv);

        const steps = alertData.explain_steps || [];
        steps.forEach(function(step) {
          const stepDiv = document.createElement("div");
          stepDiv.className = "step-item";

          const headerDiv = document.createElement("div");
          headerDiv.className = "step-header";

          const nameSpan = document.createElement("span");
          nameSpan.className = "step-name";
          nameSpan.textContent = step.step;

          const badgeSpan = document.createElement("span");
          badgeSpan.className = "badge badge-" + step.outcome;
          badgeSpan.textContent = step.outcome.replace("_", " ");

          headerDiv.appendChild(nameSpan);
          headerDiv.appendChild(badgeSpan);

          const reasonP = document.createElement("p");
          reasonP.className = "step-reason";
          reasonP.textContent = step.reason;

          stepDiv.appendChild(headerDiv);
          stepDiv.appendChild(reasonP);

          explainPanel.appendChild(stepDiv);
        });
      })
      .catch(function(err) {
        clearElement(explainPanel);
        const errDiv = document.createElement("div");
        errDiv.className = "empty-state";
        errDiv.textContent = "Failed to load explanation details.";
        explainPanel.appendChild(errDiv);
      });
  }
})();
</script>
</body>
</html>
"""


def create_triage_router(
    api_key: str = "",
    context_db_path: Optional[Path | str] = None,
    store: Optional[AlertStore] = None,
    auth_dep: Optional[Callable] = None,
) -> APIRouter:
    """
    Creates and configures FastAPI APIRouter for triage alerts and the 'Why Was This Flagged?' panel.
    """
    router = APIRouter()

    p_db = Path(context_db_path) if context_db_path else Path("server_data/telemetry_context.db")
    alert_store = store or AlertStore(db_path=p_db)

    # Auth dependency fallback
    if auth_dep is None:
        def default_auth(x_api_key: str = Header(default="")):
            if not secrets.compare_digest(x_api_key, api_key):
                raise HTTPException(401, "bad api key")
        effective_auth = default_auth
    else:
        effective_auth = auth_dep

    @router.get("/api/alerts")
    def list_alerts_endpoint(
        device: Optional[str] = Query(None, alias="device"),
        severity: Optional[str] = None,
        since: Optional[str] = None,
        limit: int = 100,
        _auth: None = Depends(effective_auth),
    ):
        capped_limit = max(1, min(500, limit))
        items = alert_store.list_alerts(device_id=device, severity=severity, since=since, limit=capped_limit)
        return [clean_alert_for_api(item) for item in items]

    @router.get("/api/alerts/{alert_id}")
    def get_alert_endpoint(
        alert_id: int,
        _auth: None = Depends(effective_auth),
    ):
        item = alert_store.get_alert(alert_id)
        if not item:
            raise HTTPException(404, "Alert not found")
        cleaned = clean_alert_for_api(item)
        cleaned["explain_steps"] = explain(item)
        return cleaned

    @router.get("/api/triage/health")
    def get_triage_health_endpoint(
        _auth: None = Depends(effective_auth),
    ):
        return alert_store.get_health()

    @router.get("/triage", response_class=HTMLResponse)
    def triage_panel_endpoint():
        return HTMLResponse(content=HTML_PANEL, media_type="text/html")

    return router
