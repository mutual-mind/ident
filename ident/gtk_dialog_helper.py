"""Private GTK4 helper for Ident's single-window approval/response flow.

This module is launched by the signer with newline-delimited JSON over private
stdin/stdout pipes. It performs no signing and receives no private key.
"""

from __future__ import annotations

import json
import sys
import threading

import gi

gi.require_version("Gtk", "4.0")
from gi.repository import GLib, Gtk  # noqa: E402

APP_NAME = "Ident SSH Signer"


def emit(event: str, **fields: object) -> None:
    print(json.dumps({"event": event, **fields}, separators=(",", ":")), flush=True)


def main() -> int:
    first = sys.stdin.readline()
    if not first:
        return 2
    request = json.loads(first)
    loop = GLib.MainLoop()
    state = {"stage": "approve", "closing": False}

    window = Gtk.Window(title=APP_NAME)
    window.set_default_size(760, 260)
    window.set_resizable(True)
    outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
    outer.set_margin_top(18)
    outer.set_margin_bottom(18)
    outer.set_margin_start(18)
    outer.set_margin_end(18)
    window.set_child(outer)

    message = Gtk.Label(label=request["confirmation"])
    message.set_xalign(0)
    message.set_wrap(True)
    message.set_selectable(True)
    outer.append(message)

    response_label = Gtk.Label(label="response")
    response_label.set_xalign(0)
    response_label.set_visible(False)
    outer.append(response_label)

    response = Gtk.Entry()
    response.set_hexpand(True)
    response.set_visible(False)
    outer.append(response)

    buttons = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
    buttons.set_halign(Gtk.Align.END)
    outer.append(buttons)
    cancel = Gtk.Button(label="No")
    accept = Gtk.Button(label="Yes")
    buttons.append(cancel)
    buttons.append(accept)

    def close_silently() -> None:
        state["closing"] = True
        window.close()
        if loop.is_running():
            loop.quit()

    def on_close(*_args):
        if not state["closing"]:
            emit("cancel" if state["stage"] == "approve" else "cancel_response")
        if loop.is_running():
            loop.quit()
        return False

    def on_cancel(_button) -> None:
        emit("cancel" if state["stage"] == "approve" else "cancel_response")
        close_silently()

    def on_accept(_button) -> None:
        if state["stage"] == "approve":
            accept.set_sensitive(False)
            message.set_label("Signing the approved challenge…")
            emit("approve")
            return
        accept.set_sensitive(False)
        cancel.set_sensitive(False)
        emit("copy")

    def handle(command: dict[str, object]) -> bool:
        event = command.get("event")
        if event == "response":
            encoded = str(command["value"])
            state["stage"] = "response"
            message.set_label(
                f"Response for {request['origin']}\n\n"
                "Copy this response into the website's response field."
            )
            response.set_text(encoded)
            response_label.set_visible(True)
            response.set_visible(True)
            response.grab_focus()
            response.select_region(0, -1)
            cancel.set_label("Cancel")
            accept.set_label("Copy")
            accept.set_sensitive(True)
            return False
        if event == "copy_error":
            message.set_label(
                f"Response for {request['origin']}\n\n"
                f"Clipboard copy failed: {command.get('message', 'unknown error')}. "
                "The response remains selected below."
            )
            response.grab_focus()
            response.select_region(0, -1)
            cancel.set_sensitive(True)
            accept.set_sensitive(True)
            return False
        if event == "copied":
            close_silently()
            return False
        if event == "fatal":
            message.set_label(str(command.get("message", "Signing failed.")))
            cancel.set_label("Close")
            cancel.set_sensitive(True)
            accept.set_visible(False)
            return False
        return False

    def reader() -> None:
        for line in sys.stdin:
            try:
                command = json.loads(line)
            except json.JSONDecodeError:
                continue
            GLib.idle_add(handle, command)

    cancel.connect("clicked", on_cancel)
    accept.connect("clicked", on_accept)
    window.connect("close-request", on_close)
    threading.Thread(target=reader, daemon=True).start()
    window.present()
    loop.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
