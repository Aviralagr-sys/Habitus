"""
src/telemetry/context_runner.py — Context collection execution runner and CLI.

Enforces consent gating before collection, batches context telemetry to ContextClient,
reports honest collector heartbeats, and supports --dry-run mode.
"""

from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path
import sys
import time
from typing import Any, Dict, List, Optional

from telemetry.collectors import (
    CollectorManager,
    ConsentGate,
    FakeProcessCollector,
    FakeConnectionCollector,
    FakeContextCollector,
    FakeOsEventCollector,
)
from telemetry.context_client import ContextClient

logger = logging.getLogger(__name__)


class ContextRunner:
    """
    Coordinates context collection ticks, batch construction, and heartbeat dispatch.
    """

    def __init__(
        self,
        manager: CollectorManager,
        client: ContextClient,
        interval_s: float = 15.0,
    ):
        self.manager = manager
        self.client = client
        self.interval_s = interval_s

    def tick_once(self) -> Dict[str, Any]:
        """
        Executes one consent-gated tick, builds and posts batch, and emits collector heartbeat.
        """
        tick = self.manager.collect_tick()
        if not tick.get("consent_granted"):
            return {"status": "refused_no_consent", "posted": False}

        batch = self.client.build_batch(tick)
        posted = self.client.post(batch)

        # Honest collector heartbeat reporting: connection_events boolean, os_events False
        hb = tick.get("heartbeat") or {}
        cols = hb.get("collectors") or {}
        data = tick.get("data") or {}
        has_conn = bool(cols.get("connection") or data.get("connection_events"))
        notes = {"connection_events": has_conn, "os_events": False}
        hb_ts = hb.get("ts")

        self.client.post_heartbeat(notes=notes, hb_ts=hb_ts)

        return {"status": "ok", "posted": posted, "batch": batch}

    def run_loop(self, max_ticks: Optional[int] = None) -> None:
        """Runs periodic collection ticks until interrupted or max_ticks reached."""
        ticks = 0
        while max_ticks is None or ticks < max_ticks:
            self.tick_once()
            ticks += 1
            time.sleep(self.interval_s)


def create_live_collector_manager(gate: Optional[ConsentGate] = None) -> CollectorManager:
    """
    C3: Creates live CollectorManager.
    Must never use Fakes: uses LiveProcessCollector, LiveConnectionCollector,
    LiveContextCollector, and NullOsEventCollector.
    """
    from telemetry.collectors_live import (
        LiveProcessCollector,
        LiveConnectionCollector,
        LiveContextCollector,
        NullOsEventCollector,
    )
    context_collector = LiveContextCollector()
    process_collector = LiveProcessCollector(context_source=context_collector)
    return CollectorManager(
        process_collector=process_collector,
        connection_collector=LiveConnectionCollector(),
        context_collector=context_collector,
        os_collector=NullOsEventCollector(),
        consent_gate=gate,
    )


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for context runner."""
    import os
    import warnings

    parser = argparse.ArgumentParser(description="Telemetry Context Telemetry Runner")
    parser.add_argument("--dry-run", action="store_true", help="Print one fake batch and exit")
    parser.add_argument("--interval", type=float, default=15.0, help="Tick interval in seconds")
    parser.add_argument("--agent-dir", type=str, default="", help="Agent state directory for consent.json")
    parser.add_argument("--server-url", type=str, default="http://127.0.0.1:8000", help="Telemetry server URL")
    parser.add_argument("--api-key", type=str, default="", help="Ingest API key (warning: visible in process listings)")
    parser.add_argument("--device-id", type=str, default="device-01", help="Device identifier")

    args = parser.parse_args(argv)

    api_key = os.environ.get("TELEMETRY_API_KEY", "")
    if args.api_key:
        warnings.warn("Passing API key via --api-key flag is visible in process listings; prefer TELEMETRY_API_KEY env var.")
        api_key = args.api_key

    if args.dry_run:
        # Dry-run uses fake collectors and prints one batch payload
        gate = ConsentGate(no_flag=False, accept_flag=True)
        manager = CollectorManager(
            process_collector=FakeProcessCollector(),
            connection_collector=FakeConnectionCollector(),
            context_collector=FakeContextCollector(),
            os_collector=FakeOsEventCollector(),
            consent_gate=gate,
        )
        client = ContextClient(
            server_url=args.server_url,
            api_key=api_key,
            device_id=args.device_id,
        )
        tick = manager.collect_tick()
        batch = client.build_batch(tick)
        print(json.dumps(batch, indent=2))
        return 0

    # Live mode: Refuse unless consent.json exists via ConsentGate
    gate = ConsentGate(agent_dir=args.agent_dir if args.agent_dir else None)
    if not gate.check_consent(print_notice=True):
        sys.stderr.write("Enriched telemetry collection refused: no consent granted in consent.json\n")
        sys.exit(2)

    # If consent exists, initialize live collectors and runner (never uses Fakes)
    manager = create_live_collector_manager(gate=gate)
    client = ContextClient(
        server_url=args.server_url,
        api_key=api_key,
        device_id=args.device_id,
    )
    runner = ContextRunner(manager=manager, client=client, interval_s=args.interval)
    runner.tick_once()
    return 0


if __name__ == "__main__":
    sys.exit(main())
