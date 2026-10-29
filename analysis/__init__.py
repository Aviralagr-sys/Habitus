"""
analysis package for telemetry platform
"""

import pandas as pd

# Compatibility helper: support .isoformat() on DatetimeIndex
if not hasattr(pd.DatetimeIndex, "isoformat"):
    setattr(pd.DatetimeIndex, "isoformat", lambda self: [t.isoformat() for t in self])
