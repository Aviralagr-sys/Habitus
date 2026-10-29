"""
frontend/serve.py — Local proxy and static file server for the telemetry dashboard.

Features:
- Binds 127.0.0.1 by default (port 8080, --port override).
- Serves static files from frontend/static with Content-Security-Policy: default-src 'self'.
- Proxies GET requests under /api/* to the telemetry server (TELEMETRY_SERVER_URL, default http://127.0.0.1:8000).
- Adds x-api-key header from env TELEMETRY_API_KEY server-side (never leaked to client).
- Allowlists read-only GET endpoints (non-GET returns 405, unlisted path returns 404).
- 5s upstream timeout returning HTTP 502 {"error": "upstream_unavailable"}.
- Cache-Control: no-store on /api/*.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import sys
from typing import Any, Callable, Dict, List, Optional

from fastapi import FastAPI, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
import httpx


DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8080
UPSTREAM_TIMEOUT_S = 5.0

# Pre-compiled regex allowlist for all read-only GET endpoints discovered in STEP 0
READONLY_ALLOWLIST_PATTERNS = [
    re.compile(r"^/api/health$"),
    re.compile(r"^/api/devices$"),
    re.compile(r"^/api/telemetry/latest$"),
    re.compile(r"^/api/latest$"),
    re.compile(r"^/api/metrics/catalog$"),
    re.compile(r"^/api/catalog$"),
    re.compile(r"^/api/telemetry/series$"),
    re.compile(r"^/api/analytics/status$"),
    re.compile(r"^/api/analytics/evaluation$"),
    re.compile(r"^/api/analytics/preview$"),
    re.compile(r"^/api/analytics/landscape$"),
    re.compile(r"^/api/events$"),
    re.compile(r"^/api/export\.csv$"),
    re.compile(r"^/api/settings$"),
    re.compile(r"^/api/logs/samples$"),
    re.compile(r"^/api/logs/system$"),
    re.compile(r"^/api/logs/service$"),
    re.compile(r"^/api/process/[a-zA-Z0-9_\-\.]+$"),
    re.compile(r"^/api/connections/[a-zA-Z0-9_\-\.]+$"),
    re.compile(r"^/api/context/(?!ingest$)[a-zA-Z0-9_\-\.]+$"),
    re.compile(r"^/api/alerts$"),
    re.compile(r"^/api/alerts/\d+$"),
    re.compile(r"^/api/triage/health$"),
    re.compile(r"^/api/admin/peers$"),
]


def is_allowed_path(path: str) -> bool:
    """Check if the path matches the read-only allowlist."""
    clean_path = path.split("?")[0].rstrip("/") or "/"
    for pattern in READONLY_ALLOWLIST_PATTERNS:
        if pattern.match(clean_path):
            return True
    return False


def create_frontend_app(
    server_url: Optional[str] = None,
    api_key: Optional[str] = None,
    transport: Optional[httpx.AsyncBaseTransport] = None,
    static_dir: Optional[Path | str] = None,
) -> FastAPI:
    """Create and configure the FastAPI frontend dashboard application."""
    app = FastAPI(title="Telemetry Dashboard Frontend", docs_url=None, redoc_url=None)

    resolved_static_dir = Path(static_dir) if static_dir else Path(__file__).resolve().parent / "static"

    # CSP and security headers middleware for static assets
    @app.middleware("http")
    async def add_security_headers(request: Request, call_next: Callable) -> Response:
        response = await call_next(request)
        if not request.url.path.startswith("/api/"):
            response.headers["Content-Security-Policy"] = "default-src 'self'"
        return response

    @app.api_route("/api/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"])
    async def proxy_api(request: Request, path: str) -> Response:
        # 1. Non-GET methods return 405 Method Not Allowed
        if request.method != "GET":
            return Response(
                status_code=405,
                content="Method Not Allowed",
                media_type="text/plain",
                headers={"Cache-Control": "no-store"},
            )

        full_path = f"/api/{path}"
        # 2. Paths not in allowlist return 404 Not Found
        if not is_allowed_path(full_path):
            return Response(
                status_code=404,
                content="Not Found",
                media_type="text/plain",
                headers={"Cache-Control": "no-store"},
            )

        # 3. Construct upstream URL
        upstream_base = (server_url or os.environ.get("TELEMETRY_SERVER_URL", "http://127.0.0.1:8000")).rstrip("/")
        target_url = f"{upstream_base}{full_path}"
        if request.url.query:
            target_url = f"{target_url}?{request.url.query}"

        # 4. Prepare request headers (inject secret server-side)
        effective_key = api_key if api_key is not None else os.environ.get("TELEMETRY_API_KEY", "")
        req_headers = {}
        for k, v in request.headers.items():
            if k.lower() not in ("host", "content-length", "x-api-key"):
                req_headers[k] = v

        if effective_key:
            req_headers["x-api-key"] = effective_key

        # 5. Forward request with 5s timeout
        try:
            async with httpx.AsyncClient(timeout=UPSTREAM_TIMEOUT_S, transport=transport) as client:
                upstream_resp = await client.get(target_url, headers=req_headers)

                resp_headers = {}
                for k, v in upstream_resp.headers.items():
                    # Strip any potential sensitive key reflections from headers
                    if "api-key" not in k.lower() and "auth" not in k.lower():
                        resp_headers[k] = v
                resp_headers["Cache-Control"] = "no-store"

                return Response(
                    content=upstream_resp.content,
                    status_code=upstream_resp.status_code,
                    headers=resp_headers,
                    media_type=upstream_resp.headers.get("content-type"),
                )
        except (httpx.ConnectError, httpx.TimeoutException, httpx.RequestError):
            return JSONResponse(
                status_code=502,
                content={"error": "upstream_unavailable"},
                headers={"Cache-Control": "no-store"},
            )

    # Mount static files
    if resolved_static_dir.exists():
        app.mount("/", StaticFiles(directory=str(resolved_static_dir), html=True), name="static")

    return app


app = create_frontend_app()


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for frontend/serve.py."""
    parser = argparse.ArgumentParser(description="Telemetry frontend dashboard server")
    parser.add_argument("--host", default=DEFAULT_HOST, help="Host to bind (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Port to bind (default: 8080)")

    args = parser.parse_args(argv)

    import uvicorn
    uvicorn.run(app, host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
