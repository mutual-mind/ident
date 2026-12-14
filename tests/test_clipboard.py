from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

from ident import clipboard


def test_wayland_clipboard_detaches_forked_provider_output() -> None:
    with (
        patch.object(clipboard.sys, "platform", "linux"),
        patch.object(clipboard.os, "name", "posix"),
        patch.object(clipboard.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}" if name == "wl-copy" else None),
        patch.object(clipboard.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run,
    ):
        assert clipboard.copy("proof") == "Wayland clipboard"
    command = run.call_args.args[0]
    kwargs = run.call_args.kwargs
    assert "--sensitive" in command
    assert kwargs["stdout"] is clipboard.subprocess.DEVNULL
    assert kwargs["stderr"] is clipboard.subprocess.DEVNULL
