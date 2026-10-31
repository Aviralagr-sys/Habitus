"""Habitus Connect: the one-file Windows app a user downloads from the website.

First run: takes the device key from its own file name (the website's "Connect this laptop" button
downloads it as HabitusConnect-<key>.exe), or asks for one if the name has none; saves it, adds itself
to the user's start-up programs (no admin rights needed) and starts sending readings. Later runs (at
login) just send readings in the background. `HabitusConnect.exe --uninstall` removes it again.

Build (Windows): python -m PyInstaller --onefile --noconsole --name HabitusConnect --paths src tools/habitus_connect.py
"""
from __future__ import annotations

import os
import re
import shutil
import threading
import sys
from pathlib import Path

SERVER = os.environ.get("HABITUS_SERVER", "https://habitus-one.vercel.app")
HOME = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "Habitus"
KEY_FILE = HOME / "device_key.txt"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
DEVICE_PREFIX = "cop_dev_"


def valid_key(k: str) -> bool:
    """A device key from the Account page: cop_dev_<8 hex>_<secret>, nothing else (an admin key or a password is refused)."""
    parts = k.strip().split("_")
    return k.strip().startswith(DEVICE_PREFIX) and len(parts) >= 4 and len(parts[2]) == 8 and len(k.strip()) >= 40


_KEY_IN_NAME = re.compile(r"cop_dev_[0-9a-f]{8}_[A-Za-z0-9_-]+")


def key_from_name(path: str) -> str:
    """The key the website put in the download's name; a browser's " (1)" suffix is not part of it."""
    m = _KEY_IN_NAME.search(Path(path).stem)
    return m.group(0) if m and valid_key(m.group(0)) else ""


def _dialog(kind: str, text: str) -> str:
    import tkinter as tk
    from tkinter import messagebox, simpledialog
    root = tk.Tk()
    root.withdraw()
    try:
        if kind == "ask":
            return simpledialog.askstring("Habitus", text, parent=root) or ""
        (messagebox.showerror if kind == "error" else messagebox.showinfo)("Habitus", text, parent=root)
        return ""
    finally:
        root.destroy()


def _already_running() -> bool:
    import ctypes
    ctypes.windll.kernel32.CreateMutexW(None, False, "Local\\HabitusConnect")
    return ctypes.windll.kernel32.GetLastError() == 183   # ERROR_ALREADY_EXISTS


def _set_startup(exe: Path | None) -> None:
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
        if exe is None:
            try:
                winreg.DeleteValue(k, "Habitus")
            except FileNotFoundError:
                pass
        else:
            winreg.SetValueEx(k, "Habitus", 0, winreg.REG_SZ, f'"{exe}"')


def main(argv: list[str]) -> int:
    if "--uninstall" in argv:
        _set_startup(None)
        KEY_FILE.unlink(missing_ok=True)
        _dialog("info", "Habitus is removed from start-up and this laptop is unlinked. Delete the device key on the website too.")
        return 0
    if _already_running():
        _dialog("info", "Habitus is already running on this laptop.")
        return 0
    HOME.mkdir(parents=True, exist_ok=True)
    if not KEY_FILE.exists():
        key = (key_from_name(sys.executable) if getattr(sys, "frozen", False) else "") or \
            _dialog("ask", "Paste the device key from your Habitus Account page\n(key icon at the top right > Connect a laptop > Create device key):").strip()
        if not valid_key(key):
            _dialog("error", "That is not a device key. On the website click the key icon at the top right, then Create device key, and copy the key it shows.")
            return 1
        KEY_FILE.write_text(key, encoding="utf-8")
        if getattr(sys, "frozen", False):        # the built .exe: keep a copy where it survives the Downloads folder being cleaned
            exe = HOME / "HabitusConnect.exe"
            if Path(sys.executable).resolve() != exe.resolve():
                shutil.copy2(sys.executable, exe)
            _set_startup(exe)
        # shown alongside, so readings start even before the user closes the message
        threading.Thread(target=_dialog, args=("info", "This laptop is now linked to your Habitus account.\n"
                         "It sends readings in the background and starts again after a restart.\nOpen the website to see it."), daemon=True).start()
    from telemetry.agent import main as agent_main
    agent_main(["--server", SERVER, "--key-file", str(KEY_FILE), "--dir", str(HOME / "spool")])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
