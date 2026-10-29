"""
src/telemetry/catalog.py — Process catalog loader, categorization, and allowed path checking.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, Any, List, Optional
import yaml


_CATALOG_CACHE: Optional[Dict[str, Any]] = None


def get_catalog_path() -> Path:
    base = Path(__file__).parent
    p = base / "process_catalog.yaml"
    if p.exists():
        return p
    p = Path("process_catalog.yaml")
    if p.exists():
        return p
    return base / "process_catalog.yaml"


def load_catalog(force_reload: bool = False) -> Dict[str, Any]:
    global _CATALOG_CACHE
    if _CATALOG_CACHE is not None and not force_reload:
        return _CATALOG_CACHE

    p = get_catalog_path()
    if not p.exists():
        return {}

    with open(p, "r", encoding="utf-8") as f:
        _CATALOG_CACHE = yaml.safe_load(f) or {}
    return _CATALOG_CACHE


def get_known_os_processes() -> Dict[str, Dict[str, Any]]:
    catalog = load_catalog()
    raw = catalog.get("known_os_processes", [])
    out: Dict[str, Dict[str, Any]] = {}
    for item in raw:
        if isinstance(item, dict) and "name" in item:
            out[item["name"].lower()] = item
    return out


def get_allowed_paths_for_process(name: str) -> Dict[str, Any]:
    name_lower = name.lower()
    catalog = load_catalog()

    # Check known_os_processes first
    for item in catalog.get("known_os_processes", []):
        if item.get("name", "").lower() == name_lower:
            return item

    # Check categories
    for cat_name, cat in catalog.get("categories", {}).items():
        for proc in cat.get("processes", []):
            if proc.get("name", "").lower() == name_lower:
                return proc

    return {}


def get_suspicious_ports() -> List[int]:
    catalog = load_catalog()
    return catalog.get("suspicious_ports", [4444, 1337, 31337, 6667, 8888, 9001, 9999])


def get_never_explain_apps() -> List[str]:
    catalog = load_catalog()
    return [p.lower() for p in catalog.get("never_explain_app", [])]


def matches_allowed_path(path_str: str, allowed_patterns: List[str]) -> bool:
    """Check if a path matches any allowed pattern using case-insensitive fnmatch."""
    import fnmatch
    normalized = path_str.replace("/", "\\").lower()
    for pattern in allowed_patterns:
        norm_pattern = pattern.replace("/", "\\").lower()
        if fnmatch.fnmatch(normalized, norm_pattern):
            return True
    return False


def classify_exe_path(
    exe_path: str,
    device_roots: Optional[List[str]] = None,
) -> str:
    """
    G1/J2: Classifies executable path into exe_class.
    Values: 'system', 'program_files', 'user_profile', 'temp', 'downloads', 'dev_root', 'other'.
    Boundary-safe root matching; checks temp and downloads BEFORE dev_root so roots never lift strong classes.
    """
    if not exe_path:
        return "other"

    norm_path = os.path.normpath(exe_path).replace("/", "\\").lower()

    # J2: Check temp and downloads BEFORE dev_root so roots never lift strong classes
    if "\\temp\\" in norm_path or "\\tmp\\" in norm_path or norm_path.endswith("\\temp") or norm_path.endswith("\\tmp"):
        return "temp"

    if "\\downloads\\" in norm_path or norm_path.endswith("\\downloads"):
        return "downloads"

    # J2: Boundary-safe root match (root + "\\" or exact)
    if device_roots:
        for root in device_roots:
            norm_root = os.path.normpath(root).replace("/", "\\").lower().rstrip("\\")
            if norm_path == norm_root or norm_path.startswith(norm_root + "\\"):
                return "dev_root"

    win_dir = os.environ.get("SystemRoot", r"C:\Windows").replace("/", "\\").lower().rstrip("\\")
    if norm_path == win_dir or norm_path.startswith(win_dir + "\\"):
        return "system"

    prog_files = os.environ.get("ProgramFiles", r"C:\Program Files").replace("/", "\\").lower().rstrip("\\")
    prog_files_x86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)").replace("/", "\\").lower().rstrip("\\")
    if (norm_path == prog_files or norm_path.startswith(prog_files + "\\") or
            norm_path == prog_files_x86 or norm_path.startswith(prog_files_x86 + "\\")):
        return "program_files"

    user_prof = os.environ.get("USERPROFILE", r"C:\Users").replace("/", "\\").lower().rstrip("\\")
    if norm_path == user_prof or norm_path.startswith(user_prof + "\\") or "\\appdata\\" in norm_path:
        return "user_profile"

    return "other"

