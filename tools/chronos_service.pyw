"""Windowless entry point: `pythonw tools/chronos_service.pyw watchdog` (what the Windows startup entry runs)."""
import os
import sys

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(root, "src"))
os.chdir(root)
from telemetry.watchdog import main  # noqa: E402

sys.exit(main(sys.argv[1:]))
