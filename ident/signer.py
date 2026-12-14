"""Cross-platform desktop broker for origin-bound SSHSIG login challenges."""

from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

from .clipboard import ClipboardError, copy as copy_to_clipboard
from .config import Identity, default_config_path, load_config, save_identity
from .discovery import default_ssh_dir, discover_ssh_keypairs
from .protocol import Challenge, ProtocolError, parse_signing_uri
from .sshsig import SSHSIGError, create_proof, fingerprint_for

APP_NAME = "Ident SSH Signer"
URI_SCHEMES = ("ident-ssh", "org.mutualmind.ssh-sign")


def _zenity() -> str | None:
    return shutil.which("zenity") if sys.platform.startswith("linux") else None


def _kdialog() -> str | None:
    return shutil.which("kdialog") if sys.platform.startswith("linux") else None


class SignerError(RuntimeError):
    pass


def identity_fingerprint(identity: Identity) -> str:
    return identity.fingerprint or fingerprint_for(identity.key)


def identity_display(identity: Identity) -> str:
    return f"{identity.label} — {identity_fingerprint(identity)} [{identity.source}]"


def available_identities(
    challenge: Challenge,
    *,
    config_path: Path | None,
    ssh_dir: Path | None,
    include_discovered: bool,
) -> list[Identity]:
    configured = [
        identity
        for identity in load_config(config_path, missing_ok=True)
        if identity.permits(challenge)
    ]
    result = list(configured)
    seen_paths = {identity.key.expanduser().resolve() for identity in configured}
    seen_fingerprints: set[str] = set()
    for identity in configured:
        try:
            seen_fingerprints.add(identity_fingerprint(identity))
        except SSHSIGError:
            continue

    if include_discovered:
        for candidate in discover_ssh_keypairs(ssh_dir):
            if candidate.key in seen_paths or candidate.fingerprint in seen_fingerprints:
                continue
            result.append(
                Identity(
                    id=f"discovered:{candidate.fingerprint}",
                    label=candidate.label,
                    key=candidate.key,
                    origins=(challenge.origin,),
                    namespaces=(challenge.namespace,),
                    actions=(challenge.action,),
                    source=f"discovered: {candidate.source}",
                    fingerprint=candidate.fingerprint,
                )
            )
            seen_paths.add(candidate.key)
            seen_fingerprints.add(candidate.fingerprint)
    return result


def _tk_root():
    try:
        import tkinter as tk
        root = tk.Tk()
        root.withdraw()
        return root
    except Exception:  # noqa: BLE001
        return None


def choose_identity(identities: list[Identity], challenge: Challenge) -> Identity:
    allowed = [identity for identity in identities if identity.permits(challenge)]
    if not allowed:
        raise SignerError(
            f"no usable SSH identity permits {challenge.action} at {challenge.origin} "
            f"under namespace {challenge.namespace}"
        )
    if len(allowed) == 1:
        return allowed[0]

    # Gtk's list view has the interaction expected for a compact chooser:
    # the first row starts selected, Enter/OK accepts it, and double-clicking
    # activates the row. This is available on many Linux desktops even when
    # the Python runtime has no X11-capable Tk.
    zenity = _zenity()
    if zenity:
        args = [
            zenity,
            "--list",
            "--title",
            APP_NAME,
            "--text",
            f"Choose an identity for {challenge.origin}\nDouble-click an identity, press Enter, or choose OK.",
            "--column",
            "id",
            "--column",
            "identity",
            "--hide-column",
            "1",
            "--print-column",
            "1",
            "--width",
            "820",
            "--height",
            "360",
        ]
        for identity in allowed:
            args.extend((identity.id, identity_display(identity)))
        result = subprocess.run(args, check=False, capture_output=True, text=True)
        if result.returncode != 0:
            raise SignerError("identity selection was canceled")
        selected = result.stdout.strip()
        return next(identity for identity in allowed if identity.id == selected)

    kdialog = _kdialog()
    if kdialog:
        args = [
            kdialog,
            "--title",
            APP_NAME,
            "--default",
            allowed[0].id,
            "--menu",
            f"Choose an identity for {challenge.origin}",
        ]
        for identity in allowed:
            args.extend((identity.id, identity_display(identity)))
        result = subprocess.run(args, check=False, capture_output=True, text=True)
        if result.returncode != 0:
            raise SignerError("identity selection was canceled")
        selected = result.stdout.strip()
        return next(identity for identity in allowed if identity.id == selected)

    root = _tk_root()
    if root is not None:
        import tkinter as tk
        from tkinter import ttk

        selected: list[Identity] = []
        window = tk.Toplevel(root)
        window.title(APP_NAME)
        window.minsize(720, 280)
        ttk.Label(
            window,
            text=(
                f"Choose an identity for\n{challenge.origin}\n\n"
                "Double-click an identity, press Enter, or choose OK."
            ),
            justify="left",
            padding=12,
        ).pack(fill="x")
        identity_list = tk.Listbox(window, exportselection=False, activestyle="dotbox")
        for identity in allowed:
            identity_list.insert(tk.END, identity_display(identity))
        identity_list.selection_set(0)
        identity_list.activate(0)
        identity_list.pack(fill="both", expand=True, padx=12, pady=(0, 8))

        def accept(_event=None):
            current = identity_list.curselection()
            if not current:
                return "break"
            selected.append(allowed[int(current[0])])
            window.destroy()
            return "break"

        buttons = ttk.Frame(window, padding=(12, 0, 12, 12))
        buttons.pack(fill="x")
        ttk.Button(buttons, text="Cancel", command=window.destroy).pack(side="right")
        ttk.Button(buttons, text="OK", command=accept).pack(side="right", padx=(0, 8))
        identity_list.bind("<Double-1>", accept)
        identity_list.bind("<Return>", accept)
        window.bind("<Escape>", lambda _event: window.destroy())
        window.protocol("WM_DELETE_WINDOW", window.destroy)
        window.grab_set()
        identity_list.focus_set()
        root.wait_window(window)
        root.destroy()
        if selected:
            return selected[0]
        raise SignerError("identity selection was canceled")

    if not sys.stdin.isatty():
        raise SignerError("several identities match; pass --identity")
    for index, identity in enumerate(allowed, 1):
        print(
            f"{index}. {identity_display(identity)}",
            file=sys.stderr,
        )
    try:
        return allowed[int(input("Identity number: ")) - 1]
    except (ValueError, IndexError) as exc:
        raise SignerError("invalid identity selection") from exc


def confirm(challenge: Challenge, identity: Identity) -> None:
    text = (
        "Approve SSH authentication?\n\n"
        f"Origin: {challenge.origin}\n"
        f"Action: {challenge.action}\n"
        f"Namespace: {challenge.namespace}\n"
        f"Identity: {identity.label}\n"
        f"Fingerprint: {identity_fingerprint(identity)}\n"
        f"Key source: {identity.source}\n\n"
        "Only approve if you initiated this request."
    )
    kdialog = _kdialog()
    if kdialog:
        result = subprocess.run(
            [kdialog, "--title", APP_NAME, "--yesno", text],
            check=False,
        )
        if result.returncode != 0:
            raise SignerError("signing was canceled")
        return

    root = _tk_root()
    if root is not None:
        from tkinter import messagebox
        approved = messagebox.askyesno(APP_NAME, text, parent=root)
        root.destroy()
        if not approved:
            raise SignerError("signing was canceled")
        return
    if not sys.stdin.isatty():
        raise SignerError("local confirmation is unavailable")
    print(text, file=sys.stderr)
    if input("Type YES to approve: ") != "YES":
        raise SignerError("signing was canceled")


def notify(text: str, *, error: bool = False) -> None:
    kdialog = _kdialog()
    if kdialog:
        subprocess.run(
            [kdialog, "--title", APP_NAME, "--error" if error else "--msgbox", text],
            check=False,
        )
        return
    root = _tk_root()
    if root is not None:
        from tkinter import messagebox
        (messagebox.showerror if error else messagebox.showinfo)(APP_NAME, text, parent=root)
        root.destroy()
        return
    if shutil.which("notify-send"):
        subprocess.run(
            ["notify-send", "--urgency", "critical" if error else "normal", APP_NAME, text],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


def present_response(
    response: str,
    *,
    challenge: Challenge,
    clipboard: str | None,
) -> None:
    copied = (
        f"The response is already copied to the {clipboard}."
        if clipboard
        else "Copy the selected response below."
    )
    prompt = (
        f"Response for {challenge.origin}\n\n"
        f"{copied} Paste it into the website's response field."
    )
    kdialog = _kdialog()
    if kdialog:
        # KDialog focuses and selects the default input text, making the literal
        # response available even when clipboard integration is unavailable.
        subprocess.run(
            [kdialog, "--title", APP_NAME, "--inputbox", prompt, response],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return

    root = _tk_root()
    if root is not None:
        import tkinter as tk
        from tkinter import ttk

        window = tk.Toplevel(root)
        window.title(APP_NAME)
        window.resizable(True, False)
        ttk.Label(window, text=prompt, justify="left", padding=12).pack(fill="x")
        value = tk.StringVar(value=response)
        entry = ttk.Entry(window, textvariable=value, width=92)
        entry.pack(fill="x", padx=12, pady=(0, 10))
        entry.focus_set()
        entry.selection_range(0, tk.END)
        entry.icursor(tk.END)
        buttons = ttk.Frame(window)
        buttons.pack(fill="x", padx=12, pady=(0, 12))
        ttk.Button(
            buttons,
            text="Copy again",
            command=lambda: copy_to_clipboard(value.get()),
        ).pack(side="left")
        ttk.Button(buttons, text="Close", command=window.destroy).pack(side="right")
        window.protocol("WM_DELETE_WINDOW", window.destroy)
        window.grab_set()
        root.wait_window(window)
        root.destroy()
        return

    print(response)


def sign_uri(
    uri: str,
    *,
    config_path: Path | None = None,
    identity_id: str | None = None,
    ssh_dir: Path | None = None,
    include_discovered: bool = True,
    require_confirmation: bool = True,
) -> tuple[dict[str, str], Identity, Challenge]:
    challenge = parse_signing_uri(uri, accepted_namespaces=None)
    identities = available_identities(
        challenge,
        config_path=config_path,
        ssh_dir=ssh_dir,
        include_discovered=include_discovered,
    )
    if identity_id:
        identities = [i for i in identities if i.id == identity_id]
        if not identities:
            raise SignerError(f"unknown or disallowed identity: {identity_id}")
    identity = choose_identity(identities, challenge)
    if require_confirmation:
        confirm(challenge, identity)
    return create_proof(challenge, identity.key), identity, challenge


def _quoted_executable() -> str:
    executable = Path(sys.executable if getattr(sys, "frozen", False) else shutil.which("ident-ssh-signer") or sys.argv[0]).resolve()
    return str(executable)


def install_uri_handler() -> None:
    executable = _quoted_executable()
    if os.name == "nt":
        import winreg
        for scheme in URI_SCHEMES:
            root = fr"Software\Classes\{scheme}"
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, root) as key:
                winreg.SetValueEx(key, None, 0, winreg.REG_SZ, f"URL:{APP_NAME}")
                winreg.SetValueEx(key, "URL Protocol", 0, winreg.REG_SZ, "")
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, root + r"\shell\open\command") as key:
                winreg.SetValueEx(key, None, 0, winreg.REG_SZ, f'"{executable}" "%1"')
        return
    if sys.platform == "darwin":
        raise SignerError(
            "install the signed Ident SSH Signer.app bundle; its Info.plist registers ident-ssh"
        )
    data_home = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    applications = data_home / "applications"
    applications.mkdir(parents=True, exist_ok=True)
    desktop = applications / "org.ident.SSHSigner.desktop"
    desktop.write_text(
        "\n".join(
            (
                "[Desktop Entry]",
                "Type=Application",
                f"Name={APP_NAME}",
                f"Exec={shlex.quote(executable)} %u",
                "Terminal=false",
                "NoDisplay=true",
                "MimeType=x-scheme-handler/ident-ssh;x-scheme-handler/org.mutualmind.ssh-sign;",
                "Categories=Utility;Security;",
                "",
            )
        ),
        encoding="utf-8",
    )
    if shutil.which("update-desktop-database"):
        subprocess.run(["update-desktop-database", str(applications)], check=False)
    if shutil.which("xdg-mime"):
        for scheme in URI_SCHEMES:
            subprocess.run(
                ["xdg-mime", "default", desktop.name, f"x-scheme-handler/{scheme}"],
                check=True,
            )


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Approve and sign origin-bound website challenges with an SSH key"
    )
    parser.add_argument("uri", nargs="?", help="ident-ssh:/v1 URI from a website")
    parser.add_argument("--config", type=Path, default=default_config_path())
    parser.add_argument("--identity", help="select one configured or discovered identity")
    parser.add_argument("--ssh-dir", type=Path, default=default_ssh_dir())
    parser.add_argument(
        "--no-discover",
        action="store_true",
        help="do not discover usable keypairs under ~/.ssh",
    )
    parser.add_argument("--no-confirm", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--print", dest="print_proof", action="store_true")
    parser.add_argument("--install-handler", action="store_true")
    parser.add_argument("--list", action="store_true", help="list configured identities")
    parser.add_argument(
        "--configure",
        nargs=6,
        metavar=("ID", "LABEL", "KEY", "ORIGIN", "NAMESPACE", "ACTION"),
        help="add or replace one scoped identity",
    )
    args = parser.parse_args(argv)

    if args.install_handler:
        install_uri_handler()
        print("installed ident-ssh URI handler")
        return 0
    if args.configure:
        identity_id, label, key, origin, namespace, action = args.configure
        key_path = Path(key).expanduser()
        if not key_path.exists():
            raise SignerError(f"SSH key does not exist: {key_path}")
        path = save_identity(
            path=args.config,
            identity_id=identity_id,
            label=label,
            key=key_path,
            origin=origin,
            namespace=namespace,
            action=action,
        )
        print(f"configured {identity_id} in {path}")
        return 0
    if args.list:
        configured = load_config(args.config, missing_ok=True)
        seen_paths: set[Path] = set()
        seen_fingerprints: set[str] = set()
        for identity in configured:
            fingerprint = identity_fingerprint(identity)
            seen_paths.add(identity.key.expanduser().resolve())
            seen_fingerprints.add(fingerprint)
            print(
                "\t".join(
                    (
                        identity.id,
                        identity.label,
                        fingerprint,
                        identity.source,
                        ",".join(identity.origins),
                        ",".join(identity.namespaces),
                        ",".join(identity.actions),
                    )
                )
            )
        if not args.no_discover:
            for candidate in discover_ssh_keypairs(args.ssh_dir):
                if candidate.key in seen_paths or candidate.fingerprint in seen_fingerprints:
                    continue
                print(
                    "\t".join(
                        (
                            f"discovered:{candidate.fingerprint}",
                            candidate.label,
                            candidate.fingerprint,
                            candidate.source,
                            "*",
                            "*",
                            "authenticate",
                        )
                    )
                )
        return 0
    if not args.uri:
        parser.error("a signing URI is required")

    proof, identity, challenge = sign_uri(
        args.uri,
        config_path=args.config,
        identity_id=args.identity,
        ssh_dir=args.ssh_dir,
        include_discovered=not args.no_discover,
        require_confirmation=not args.no_confirm,
    )
    encoded = json.dumps(proof, ensure_ascii=False, separators=(",", ":"))
    clipboard: str | None = None
    try:
        clipboard = copy_to_clipboard(encoded)
    except ClipboardError:
        pass
    if args.print_proof or clipboard is None:
        print(encoded)
    if not args.no_confirm:
        present_response(
            encoded,
            challenge=challenge,
            clipboard=clipboard,
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    try:
        return _main(argv)
    except (ClipboardError, ProtocolError, SignerError, SSHSIGError, OSError, subprocess.SubprocessError) as exc:
        message = f"{APP_NAME}: {exc}"
        notify(message, error=True)
        print(message, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
