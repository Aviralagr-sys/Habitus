"""
src/telemetry/context_client.py — Client for sending enriched context telemetry.

Builds ingest batches matching /api/context/ingest, performs bounded retries with
backoff via requests, never logs API keys, and drops failed posts without spooling.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import logging
from typing import Any, Dict, List, Optional
import requests

logger = logging.getLogger(__name__)


class ContextClient:
    """
    Client for transmitting enriched context telemetry batches and heartbeats.
    """

    def __init__(
        self,
        server_url: str = "http://127.0.0.1:8000",
        api_key: str = "",
        device_id: str = "device-01",
        timeout: float = 5.0,
        max_retries: int = 3,
        retry_backoff_s: float = 0.05,
    ):
        self.server_url = server_url.rstrip("/")
        self.api_key = api_key
        self.device_id = device_id
        self.timeout = timeout
        self.max_retries = max(1, max_retries)
        self.retry_backoff_s = retry_backoff_s
        self.failed_posts = 0
        self.successful_posts = 0

    def build_batch(self, tick: Dict[str, Any]) -> Dict[str, Any]:
        """
        Builds payload matching /api/context/ingest schema with canonical ISO timestamps.
        """
        batch_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        data = tick.get("data") if isinstance(tick, dict) and "data" in tick else tick
        if not isinstance(data, dict):
            data = {}

        raw_procs = data.get("process_samples") or []
        proc_samples: List[Dict[str, Any]] = []
        for p in raw_procs:
            if not isinstance(p, dict):
                continue
            item = dict(p)
            item.setdefault("ts", batch_ts)
            item.setdefault("exe_class", "unknown")
            proc_samples.append(item)

        raw_conns = data.get("connection_events") or []
        conn_events: List[Dict[str, Any]] = []
        for c in raw_conns:
            if not isinstance(c, dict):
                continue
            item = dict(c)
            item.setdefault("ts", batch_ts)
            item.setdefault("local_port", 0)
            item.setdefault("proto", "tcp")
            conn_events.append(item)

        raw_ctx = data.get("context")
        ctx_sample: Optional[Dict[str, Any]] = None
        if raw_ctx and isinstance(raw_ctx, dict):
            ctx_sample = dict(raw_ctx)
            ctx_sample.setdefault("ts", batch_ts)

        raw_os = data.get("os_events") or []
        os_events: List[Dict[str, Any]] = []
        for o in raw_os:
            if not isinstance(o, dict):
                continue
            item = dict(o)
            item.setdefault("ts", batch_ts)
            os_events.append(item)

        return {
            "device_id": self.device_id,
            "ts": batch_ts,
            "process_samples": proc_samples,
            "connection_events": conn_events,
            "context": ctx_sample,
            "os_events": os_events,
        }

    def post(self, batch: Dict[str, Any]) -> bool:
        """
        Posts ingest batch to /api/context/ingest with bounded retries and backoff.
        The API key is never logged. Failed posts are dropped (no spooling).
        """
        import time

        url = f"{self.server_url}/api/context/ingest"
        headers = {"x-api-key": self.api_key}

        for attempt in range(self.max_retries):
            try:
                resp = requests.post(url, json=batch, headers=headers, timeout=self.timeout)
                if resp.status_code == 200:
                    self.successful_posts += 1
                    return True
                logger.warning(
                    "Context batch ingest failed with status %s (attempt %d/%d)",
                    resp.status_code,
                    attempt + 1,
                    self.max_retries,
                )
            except Exception as exc:
                logger.warning(
                    "Context batch ingest request error (attempt %d/%d): %s",
                    attempt + 1,
                    self.max_retries,
                    exc,
                )

            if attempt < self.max_retries - 1:
                time.sleep(self.retry_backoff_s * (2**attempt))

        self.failed_posts += 1
        return False

    def post_heartbeat(self, notes: Dict[str, Any], hb_ts: Optional[str] = None) -> bool:
        """
        Posts collector_heartbeat event to /api/events with collector health flags.
        """
        import time

        url = f"{self.server_url}/api/events"
        headers = {"x-api-key": self.api_key}

        start_str = hb_ts or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        try:
            start_dt = datetime.fromisoformat(start_str.replace("Z", "+00:00"))
        except Exception:
            start_dt = datetime.now(timezone.utc)
            start_str = start_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        end_str = (start_dt + timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ")

        payload = {
            "device_id": self.device_id,
            "name": "collector_heartbeat",
            "label": "system",
            "start_ts": start_str,
            "end_ts": end_str,
            "source": "system",
            "category": "heartbeat",
            "notes": json.dumps(notes),
            "allow_overlap": True,
        }

        for attempt in range(self.max_retries):
            try:
                resp = requests.post(url, json=payload, headers=headers, timeout=self.timeout)
                if resp.status_code in (200, 201):
                    return True
                logger.warning(
                    "Heartbeat post failed with status %s (attempt %d/%d)",
                    resp.status_code,
                    attempt + 1,
                    self.max_retries,
                )
            except Exception as exc:
                logger.warning(
                    "Heartbeat post request error (attempt %d/%d): %s",
                    attempt + 1,
                    self.max_retries,
                    exc,
                )

            if attempt < self.max_retries - 1:
                time.sleep(self.retry_backoff_s * (2**attempt))

        return False
