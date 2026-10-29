"""
src/telemetry/triage_metrics.py — Read-only AST extraction of metric constants from frozen triage.py.

Extracts CPU_METRICS, MEM_METRICS, and IO_METRICS from triage.py AST without importing
telemetry.triage. Exposes them as frozensets. Fails loudly (raises ValueError)
if the function-local definitions in triage.py differ or are not found.
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Dict, FrozenSet, Tuple


def load_triage_metrics_from_source(source_text: str) -> Tuple[FrozenSet[str], FrozenSet[str], FrozenSet[str]]:
    """
    Parses source code AST, finds function-local assignments to CPU_METRICS, MEM_METRICS,
    and IO_METRICS, checks that each is defined at least twice and all definitions match,
    and returns (CPU_METRICS, MEM_METRICS, IO_METRICS) as frozensets.
    Raises ValueError if any metric definition is missing or definitions differ.
    """
    tree = ast.parse(source_text)
    metric_defs: Dict[str, list[FrozenSet[str]]] = {
        "CPU_METRICS": [],
        "MEM_METRICS": [],
        "IO_METRICS": [],
    }

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id in metric_defs:
                    elements = set()
                    if isinstance(node.value, ast.Set):
                        for elt in node.value.elts:
                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                elements.add(elt.value)
                    elif isinstance(node.value, (ast.List, ast.Tuple)):
                        for elt in node.value.elts:
                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                elements.add(elt.value)
                    metric_defs[target.id].append(frozenset(elements))

    results = {}
    for name in ("CPU_METRICS", "MEM_METRICS", "IO_METRICS"):
        defs = metric_defs[name]
        if len(defs) < 2:
            raise ValueError(f"Expected at least 2 definitions of {name} in source, found {len(defs)}")
        first_def = defs[0]
        for idx, other_def in enumerate(defs[1:], start=2):
            if other_def != first_def:
                raise ValueError(
                    f"Definitions of {name} differ in source: def 1={first_def} vs def {idx}={other_def}"
                )
        results[name] = first_def

    return results["CPU_METRICS"], results["MEM_METRICS"], results["IO_METRICS"]


def _init_metrics() -> Tuple[FrozenSet[str], FrozenSet[str], FrozenSet[str]]:
    triage_path = Path(__file__).resolve().parent / "triage.py"
    if not triage_path.exists():
        raise FileNotFoundError(f"triage.py not found at {triage_path}")
    source_text = triage_path.read_text(encoding="utf-8")
    return load_triage_metrics_from_source(source_text)


CPU_METRICS, MEM_METRICS, IO_METRICS = _init_metrics()
SUPPORTED_TRIAGE_METRICS: FrozenSet[str] = CPU_METRICS | MEM_METRICS | IO_METRICS
