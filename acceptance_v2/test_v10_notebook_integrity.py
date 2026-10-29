"""
acceptance_v2/test_v10_notebook_integrity.py — Notebook integrity and path scrubbing tests.
Verifies V10: analysis/eda.ipynb loads with nbformat.read and contains zero absolute user paths.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
import nbformat


def test_v10_notebook_loads_and_has_no_absolute_paths():
    """analysis/eda.ipynb must load cleanly with nbformat.read and have no absolute user paths."""
    nb_path = Path("analysis/eda.ipynb")
    assert nb_path.exists(), "analysis/eda.ipynb missing"

    # 1. Valid notebook format
    with open(nb_path, "r", encoding="utf-8") as f:
        nb = nbformat.read(f, as_version=4)

    assert len(nb.cells) > 0, "Notebook has 0 cells"

    # 2. Check for absolute user paths
    content = nb_path.read_text(encoding="utf-8")
    abs_path_regex = re.compile(r"[a-zA-Z]:\\(?:Users|sem 5|tmp|home)\\", re.IGNORECASE)
    matches = abs_path_regex.findall(content)
    assert len(matches) == 0, f"Found absolute user paths in analysis/eda.ipynb: {matches}"
