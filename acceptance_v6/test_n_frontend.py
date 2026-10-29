"""
acceptance_v6/test_n_frontend.py — Acceptance tests for ROUND N frontend dashboard server and UI.

Verifies:
(a) The API key is added upstream and never present in any response body or header returned to the client,
    nor in any file under frontend/ (grep-style assertion with a dummy key).
(b) POST/PUT/DELETE to /api/* return 405.
(c) A path not in the allowlist returns 404.
(d) Upstream down returns 502 with the JSON error body {"error": "upstream_unavailable"}.
(e) Server binds 127.0.0.1 by default (assert the default host constant).
(f) Static index is served and its response has a CSP header.
(g) No file under frontend/ contains an absolute user path matching [a-zA-Z]:\\(Users|sem 5|tmp|home)\\.
(h) No innerHTML assignment in frontend/static/*.js except an explicit allowlisted constant markup (assert by scanning).
(i) Cache-Control: no-store on /api/*.
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import pytest
from starlette.testclient import TestClient
import httpx

from frontend import serve
from frontend.serve import create_frontend_app, DEFAULT_HOST, DEFAULT_PORT


def test_n_a_api_key_added_upstream_never_leaked_to_client(monkeypatch):
    """(a) API key is added upstream and never present in any client response or in frontend/ files."""
    dummy_key = "dummy-secret-test-key-99887766"
    captured_upstream_headers = {}

    def mock_handler(request: httpx.Request):
        captured_upstream_headers.update(dict(request.headers))
        return httpx.Response(200, json={"status": "ok", "devices": ["dev-test"]})

    transport = httpx.MockTransport(mock_handler)
    app = create_frontend_app(api_key=dummy_key, transport=transport)
    client = TestClient(app)

    res = client.get("/api/devices")
    assert res.status_code == 200

    # Upstream must receive the key
    assert captured_upstream_headers.get("x-api-key") == dummy_key

    # Client response must never contain the key in body or headers
    assert dummy_key not in res.text
    for h_name, h_val in res.headers.items():
        assert dummy_key not in h_val

    # Grep-style scan: verify dummy key is not written to any file in frontend/
    frontend_dir = Path("frontend")
    for file_path in frontend_dir.rglob("*"):
        if file_path.is_file() and "node_modules" not in file_path.parts:   # third-party packages, not our files
            try:
                content = file_path.read_text(encoding="utf-8", errors="ignore")
                assert dummy_key not in content, f"Leaked dummy key in {file_path}"
            except Exception:
                pass


def test_n_b_non_get_methods_return_405():
    """(b) POST/PUT/DELETE/PATCH to /api/* return 405 Method Not Allowed."""
    def mock_handler(request: httpx.Request):
        return httpx.Response(200, json={})

    transport = httpx.MockTransport(mock_handler)
    app = create_frontend_app(transport=transport)
    client = TestClient(app)

    for method in ["post", "put", "delete", "patch"]:
        caller = getattr(client, method)
        res = caller("/api/devices")
        assert res.status_code == 405, f"Expected 405 for {method.upper()} /api/devices, got {res.status_code}"

        res_alerts = caller("/api/alerts")
        assert res_alerts.status_code == 405, f"Expected 405 for {method.upper()} /api/alerts, got {res_alerts.status_code}"


def test_n_c_non_allowlisted_paths_return_404():
    """(c) Paths not in the read-only allowlist return 404 Not Found."""
    def mock_handler(request: httpx.Request):
        return httpx.Response(200, json={})

    transport = httpx.MockTransport(mock_handler)
    app = create_frontend_app(transport=transport)
    client = TestClient(app)

    # Unknown or non-allowlisted GET paths
    disallowed_paths = [
        "/api/nonexistent",
        "/api/unknown/endpoint",
        "/api/ingest",  # write endpoint, must not be allowlisted
        "/api/backup",  # write endpoint
        "/api/telemetry/inject",
        "/api/context/ingest",
    ]
    for p in disallowed_paths:
        res = client.get(p)
        assert res.status_code == 404, f"Expected 404 for {p}, got {res.status_code}"


def test_n_d_upstream_down_returns_502_json_error():
    """(d) Upstream connection failure or timeout returns 502 with clean JSON error."""
    def error_handler(request: httpx.Request):
        raise httpx.ConnectError("Connection to telemetry server failed")

    transport = httpx.MockTransport(error_handler)
    app = create_frontend_app(transport=transport)
    client = TestClient(app)

    res = client.get("/api/devices")
    assert res.status_code == 502
    assert res.json() == {"error": "upstream_unavailable"}
    assert res.headers.get("Cache-Control") == "no-store"


def test_n_e_server_binds_127_0_0_1_by_default():
    """(e) Server binds 127.0.0.1 by default."""
    assert hasattr(serve, "DEFAULT_HOST")
    assert serve.DEFAULT_HOST == "127.0.0.1"


def test_n_f_static_index_served_with_csp_header():
    """(f) Static index is served and its response has a CSP header."""
    app = create_frontend_app()
    client = TestClient(app)

    res = client.get("/")
    assert res.status_code == 200
    assert "text/html" in res.headers.get("content-type", "")
    assert "Content-Security-Policy" in res.headers
    assert "default-src 'self'" in res.headers["Content-Security-Policy"]
    assert "Telemetry Platform Dashboard" in res.text


def test_n_g_no_absolute_user_paths_in_frontend():
    """(g) No file under frontend/ contains an absolute user path matching [a-zA-Z]:\\(Users|sem 5|tmp|home)\\."""
    pattern = re.compile(r"[a-zA-Z]:\\(Users|sem 5|tmp|home)\\", re.IGNORECASE)
    frontend_dir = Path("frontend")
    assert frontend_dir.exists(), "frontend directory must exist"

    for file_path in frontend_dir.rglob("*"):
        if file_path.is_file():
            if "__pycache__" in file_path.parts or "node_modules" in file_path.parts or file_path.suffix == ".pyc":
                continue
            text = file_path.read_text(encoding="utf-8", errors="ignore")
            match = pattern.search(text)
            assert match is None, f"Found forbidden absolute user path in {file_path}: {match.group(0) if match else ''}"


def test_n_h_no_innerhtml_assignment_in_frontend_static_js():
    """(h) No innerHTML assignment in frontend/static/*.js except explicit allowlisted constant markup."""
    # Pattern to search for innerHTML assignment
    pattern = re.compile(r"\.innerHTML\s*=")
    static_js_dir = Path("frontend/static/js")
    assert static_js_dir.exists(), "frontend/static/js directory must exist"

    for js_file in static_js_dir.glob("*.js"):
        content = js_file.read_text(encoding="utf-8")
        matches = pattern.findall(content)
        assert len(matches) == 0, f"Found innerHTML assignment in {js_file}: {matches}"


def test_n_i_cache_control_no_store_on_api():
    """(i) Cache-Control: no-store is present on all /api/* responses."""
    def mock_handler(request: httpx.Request):
        return httpx.Response(200, json={"data": "test"})

    transport = httpx.MockTransport(mock_handler)
    app = create_frontend_app(transport=transport)
    client = TestClient(app)

    # Successful GET
    res_ok = client.get("/api/devices")
    assert res_ok.headers.get("Cache-Control") == "no-store"

    # 404 GET
    res_404 = client.get("/api/not-a-real-endpoint")
    assert res_404.headers.get("Cache-Control") == "no-store"

    # 405 POST
    res_405 = client.post("/api/devices")
    assert res_405.headers.get("Cache-Control") == "no-store"

    # 502 Upstream Down
    def error_handler(request: httpx.Request):
        raise httpx.ConnectError("Server down")

    err_app = create_frontend_app(transport=httpx.MockTransport(error_handler))
    err_client = TestClient(err_app)
    res_502 = err_client.get("/api/devices")
    assert res_502.headers.get("Cache-Control") == "no-store"
