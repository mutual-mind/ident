"""Small cross-platform clipboard adapter for one-time proofs."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys


class ClipboardError(RuntimeError):
    pass


def copy(text: str) -> str:
    raw = text.encode("utf-8")
    if sys.platform == "darwin" and shutil.which("pbcopy"):
        result = subprocess.run(["pbcopy"], input=raw, check=False, timeout=5)
        if result.returncode == 0:
            return "macOS clipboard"
    if os.name == "nt":
        try:
            import tkinter as tk
            root = tk.Tk(); root.withdraw()
            root.clipboard_clear(); root.clipboard_append(text); root.update()
            root.destroy()
            return "Windows clipboard"
        except Exception as exc:  # noqa: BLE001
            raise ClipboardError("could not write the Windows clipboard") from exc
    candidates = (
        (["wl-copy", "--type", "text/plain;charset=utf-8", "--sensitive"], "Wayland clipboard"),
        (["xsel", "--clipboard", "--input"], "X clipboard"),
        (["xclip", "-selection", "clipboard"], "X clipboard"),
    )
    for command, label in candidates:
        if not shutil.which(command[0]):
            continue
        try:
            # wl-copy forks a clipboard-serving child.  Captured pipes remain
            # open in that child and make callers appear to hang, so output is
            # deliberately detached from the invoking broker.
            result = subprocess.run(
                command,
                input=raw,
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
        except subprocess.TimeoutExpired:
            continue
        if result.returncode == 0:
            return label
    raise ClipboardError("no usable clipboard provider was found")
